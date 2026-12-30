"""Static Campaign CI. Run this trusted copy with python3 -I, never the candidate's copy."""
import argparse
import ast
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import warnings

try:
    import yaml
except ImportError:
    sys.exit("检查环境缺少 PyYAML，请安装 PyYAML 6.0.3。")

KIB = 1024
PROJECT = re.compile(r"[0-9a-f]{24}")
STEP = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
REF = re.compile(r"[A-Za-z0-9_./-]+@[0-9][A-Za-z0-9_.-]*")
SECRET = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|"
    r"\b(?:gh[pousr]_[A-Za-z0-9]{32,}|github_pat_[\w]{40,}|(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"sk-(?:proj-)?[\w-]{24,}|xox[baprs]-[\w-]{20,})"
)
GATE = "gate/qualification.json"
LOCK = "components.lock.json"
MANIFEST = "campaign.yml"
FRONT = ("index.html", "app.js", "style.css")
BACK = ("processor.py",)


class Invalid(Exception):
    """Only fixed messages and validated locations can be sent to the CI UI."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def unique_mapping(pairs):
    result = {}
    for key, value in pairs:
        require(isinstance(key, str) and key not in result and
                key not in ("__proto__", "prototype", "constructor", "<<"),
                "配置字段重复或无效。")
        result[key] = value
    return result


class Loader(yaml.SafeLoader):
    """Prevent alias expansion, custom tags and duplicate keys in either YAML file."""
    def compose_node(self, parent, index):
        event = self.peek_event()
        require(not event.anchor and not event.tag, "YAML 不支持锚点、别名或显式标签。")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        return unique_mapping(self.construct_pairs(node, deep=deep))


# Match the editor's YAML 1.2 treatment of yes/no/on/off as ordinary strings.
Loader.yaml_implicit_resolvers = {
    key: [pair for pair in values if not pair[0].endswith((":bool", ":timestamp"))]
    for key, values in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
Loader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile("^(?:true|false)$", re.I), list("tTfF"))


def parse(files, path):
    require(path in files, "缺少 " + path + "。")
    try:
        if path.endswith(".json"):
            value = json.loads(files[path], object_pairs_hook=unique_mapping)
        else:
            value = yaml.load(files[path], Loader=Loader)
    except (ValueError, yaml.YAMLError, RecursionError, Invalid) as error:
        mark = getattr(error, "problem_mark", None)
        line = mark.line + 1 if mark else getattr(error, "lineno", None)
        location = f" 第 {line} 行" if line else ""
        raise Invalid(f"{path}{location} 格式无效，请检查语法、重复键及别名。") from None
    require(isinstance(value, dict) and value, path + " 需要非空配置对象。")
    return value


def sources(root):
    require(not root.is_symlink() and root.is_dir(), "Campaign 目录无效。")
    files, folders = {}, set()
    total = 0

    def visit(directory):
        nonlocal total
        for path in directory.iterdir():
            name = path.relative_to(root).as_posix()
            require(not path.is_symlink(), "项目中不允许符号链接。")
            if path.is_dir():
                folders.add(name)
                require(name.count("/") < 2 and len(folders) <= 184, "目录层级或数量超限。")
                visit(path)
                continue
            require(path.is_file() and len(files) < 180, "仅支持常规文件，最多 180 个。")
            size = path.stat().st_size
            total += size
            require(total <= 1024 * KIB, "单个 Campaign 超过 1 MiB。")
            if path.name in ("processor.py", "form.yml"):
                require(size <= 128 * KIB, "processor.py 或 form.yml 超过 128 KiB。")
            text = path.read_bytes().decode("utf-8")
            require("\0" not in text, "仅支持 UTF-8 文本文件。")
            require(not SECRET.search(text), "发现疑似密钥，请移除并更换后重新提交。")
            files[name] = text

    visit(root)
    require(folders == {str(parent) for name in files for parent in Path(name).parents
                        if str(parent) != "."}, "项目包含空目录。")
    return files


def graph(doc, gate, visibility):
    require(doc.get("apiVersion") == "humanbased.ai/v1alpha1" and doc.get("kind") == "Campaign",
            "campaign.yml 请检查 apiVersion 和 kind。")
    meta = doc.get("campaign")
    require(isinstance(meta, dict) and isinstance(meta.get("name"), str) and meta["name"].strip(),
            "campaign.yml 请填写 campaign.name。")
    require(meta.get("visibility") == visibility, "campaign.yml 的 campaign.visibility 与仓库可见性不符。")
    rewards = doc.get("rewards", {})
    require(isinstance(rewards, dict), "campaign.yml 请检查 rewards。")
    if "cap" in rewards:
        cap = rewards["cap"]
        require(type(cap) in (int, float) and 1 <= cap <= 5,
                "campaign.yml 的 rewards.cap 必须是 1 到 5 之间的数值。")
    rules = doc.get("eligibility")
    require(isinstance(rules, dict) and isinstance(rules.get("gates"), list)
            and isinstance(rules.get("kyc_tier"), str), "campaign.yml 请检查 eligibility。")
    require(gate.get("studio") is True and gate.get("requiredAgreements") == 2
            and gate.get("skills") == [] and gate.get("identity") is (rules["kyc_tier"] != "none"),
            "gate/qualification.json 与准入配置不符。")
    flow = doc.get("workflow", {})
    steps, entry = flow.get("steps"), flow.get("entry")
    require(isinstance(steps, dict) and isinstance(entry, str) and entry in steps,
            "campaign.yml 请检查 workflow.entry 和 steps。")
    if rules["gates"] or gate["identity"]:
        require(steps[entry].get("uses") == "access_gate@1.0", "campaign.yml 请将资格校验设为流程入口。")
    edges = {}
    for key, step in steps.items():
        require(STEP.fullmatch(key) and key not in ("done", "stuck") and isinstance(step, dict),
                "campaign.yml 包含无效节点。")
        require(("next" in step) != ("route" in step), "campaign.yml 每个节点需要 next 或 route。")
        if "route" in step:
            route = step["route"]
            require(isinstance(route.get("by"), str) and isinstance(route.get("cases"), dict)
                    and route["cases"], "campaign.yml 请检查 route.by 和 cases。")
            targets = list(route["cases"].values())
            if "default" in route:
                targets.append(route["default"])
        else:
            targets = [step["next"]]
        if "on_skip" in step:
            targets.append(step["on_skip"])
        require(all(isinstance(t, str) and (t in steps or t in ("done", "stuck")) for t in targets),
                "campaign.yml 存在无效的下游节点。")
        edges[key] = targets
    active, seen = set(), set()

    def walk(key):
        require(key not in active, "campaign.yml 流程存在循环。")
        if key not in steps or key in seen:
            return
        active.add(key)
        for target in edges[key]:
            walk(target)
        active.remove(key)
        seen.add(key)

    walk(entry)
    require(len(seen) == len(steps), "campaign.yml 存在无法到达的节点。")
    return steps


def expected_files(steps, gate, lock):
    expected = {MANIFEST, GATE, LOCK}
    multi = gate.get("multi") is True
    resolved = set()
    for key, step in steps.items():
        ui = step.get("ui", {})
        ref = step.get("uses", "")
        if ui.get("bundle"):
            role, ref, names = "frontend", ui["bundle"], FRONT
        elif ui.get("template") and ui["template"] != "lab/order-review@1":
            role, ref, names = "frontend", ui["template"], ("form.yml",)
        elif "/" in ref:
            role, names = "backend", BACK
        else:
            require(ref in ("access_gate@1.0", "data_accept@1.0") or
                    ui.get("template") == "lab/order-review@1", "campaign.yml 节点缺少组件引用。")
            continue
        require(isinstance(ref, str) and REF.fullmatch(ref), "campaign.yml 请检查组件引用和版本。")
        if multi:
            item = lock.get(key)
            require(isinstance(item, dict) and item.get("ref") == ref and item.get("kind") == role
                    and isinstance(item.get("title"), str)
                    and item.get("format") == ("yaml" if names == ("form.yml",) else None),
                    "components.lock.json 与 YAML 节点的组件、格式或版本不一致。")
            resolved.add(key)
            prefix = "components/" + key + "/"
        else:
            require(names != ("form.yml",) and lock.get(role) == ref and role not in resolved,
                    "components.lock.json 与 YAML 组件引用不一致。")
            if role == "backend":
                threshold = step.get("inputs", {}).get("review_at", {}).get("value", 1)
                require(type(threshold) is int and threshold > 0 and gate.get("reviewAt") == threshold,
                        "gate/qualification.json 的 reviewAt 与 YAML 复核门槛不一致。")
            resolved.add(role)
            prefix = role + "/"
        expected.update(prefix + name for name in names)
    require(resolved == set(lock) and (multi or resolved == {"frontend", "backend"}),
            "components.lock.json 包含未引用的组件或缺少必需组件。")
    return expected


def check_code(name, text):
    if name.endswith("index.html"):
        require(text.strip(), name + " 表单页面为空。")
    if name.endswith("app.js"):
        node = shutil.which("node")
        require(node, "检查环境缺少 Node.js。")
        result = subprocess.run([node, "--check", "--input-type=commonjs"], env={},
                                input=text.encode(), capture_output=True, timeout=5)
        require(result.returncode == 0, name + " JavaScript 语法错误。")
    if name.endswith("processor.py"):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text)
                compile(tree, "<processor>", "exec")  # Bytecode only; never exec or import this module.
        except SyntaxError as error:
            raise Invalid(f"{name} 第 {error.lineno} 行 Python 语法错误。") from None
        functions = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "process"]
        require(len(functions) == 1, name + " 需要一个同步的 process(data) 函数。")
        args = functions[0].args
        count = len(args.args) + len(args.posonlyargs)
        require(count >= 1 and count - len(args.defaults) <= 1 and None not in args.kw_defaults,
                name + " 的 process 必须能接收一个位置参数。")


class NativeInvalid(ValueError):
    """Only fixed messages and validated source paths may appear in a CI annotation."""


def validate_native(files, doc, visibility):
    """Validate v2 after the trusted sources() and parse() enforce the shared repository policy."""
    import hashlib
    import re
    import shutil
    import subprocess
    import warnings
    from graphlib import CycleError, TopologicalSorter

    def ensure(condition, message):
        if not condition:
            raise NativeInvalid(message)

    ensure(doc.get("apiVersion") == "humanbased.ai/v2" and doc.get("kind") == "Campaign",
           "campaign.yml 请检查 apiVersion 和 kind。")
    meta = doc.get("campaign")
    ensure(isinstance(meta, dict) and isinstance(meta.get("name"), str) and meta["name"].strip(),
           "campaign.yml 请填写 campaign.name。")
    ensure(visibility in ("public", "private") and meta.get("visibility") == visibility,
           "campaign.visibility 与仓库可见性不符。")
    ensure(type(meta.get("version")) is int and meta["version"] > 0, "campaign.version 必须是正整数。")
    steps = doc.get("steps")
    ensure(isinstance(steps, list) and steps, "campaign.yml 需要非空 steps 数组。")
    keys = []
    terminals = {"done", "stuck"}
    for index, step in enumerate(steps):
        ensure(isinstance(step, dict) and isinstance(step.get("params", {}), dict),
               "步骤及其 params 必须是对象。")
        for field in ("key", "nodeKey"):
            ensure(isinstance(step.get(field), str) and re.fullmatch(r"[A-Za-z0-9_-]+", step[field]),
                   "步骤 key 或 nodeKey 格式无效。")
        ensure(step["key"] not in terminals, "步骤 key 不能与流程终点重名。")
        ensure((step["nodeKey"] == "access_gate") == (index == 0), "唯一的 access_gate 必须是第一个步骤。")
        keys.append(step["key"])
    known = set(keys)
    ensure(len(known) == len(keys), "步骤 key 不能重复。")

    def target(action):
        if isinstance(action, dict):
            choices = [action[k] for k in ("to", "target", "goto") if k in action]
            ensure(len(choices) == 1, "每条连线必须指定唯一目标。")
            action = choices[0]
        ensure(isinstance(action, str) and action != keys[0] and (action in known or action in terminals),
               "连线指向未知步骤或返回 access_gate。")
        return action

    defaults, reachable = {}, {}
    for index, step in enumerate(steps):
        key = step["key"]
        edges = step.get("next", keys[index + 1:index + 2])
        ensure(isinstance(edges, list), "步骤 next 必须是数组。")
        defaults[key] = {target(edge) for edge in edges} - terminals
        reachable[key] = defaults[key].copy()
        routes = step.get("routes", {})
        ensure(isinstance(routes, dict) and isinstance(routes.get("cases", {}), dict),
               "请检查 routes 与 routes.cases。")
        actions = list(routes.get("cases", {}).values())
        actions.extend(routes[k] for k in ("default", "onMaxLoops", "on_max_loops") if k in routes)
        for action in actions:
            if isinstance(action, dict) and action.get("onMaxLoops") not in (None, "next"):
                reachable[key].add(target(action["onMaxLoops"]))
            if action != "next":
                reachable[key].add(target(action))
        if step.get("onExhausted") is not None:
            fallback = target(step["onExhausted"])
            ensure(index > 0 and fallback in known and fallback != key, "请检查 onExhausted。")
            reachable[key].add(fallback)
        reachable[key] -= terminals

    # A bounded rework route may return to an earlier step. Default next edges may not.
    try:
        TopologicalSorter(defaults).prepare()
    except CycleError:
        raise NativeInvalid("步骤 next 形成循环。") from None
    seen, pending = set(), [keys[0]]
    while pending:
        key = pending.pop()
        if key not in seen:
            seen.add(key)
            pending.extend(reachable[key] - seen)
    ensure(seen == known, "存在无法从 access_gate 到达的步骤。")

    listed = doc.get("files")
    ensure(isinstance(listed, dict) and set(files) == {"campaign.yml", *listed},
           "项目文件与 campaign.yml 中的 files 清单不一致。")
    for name, digest in listed.items():
        match = re.fullmatch(r"components/([A-Za-z0-9_-]+)/(index\.html|style\.css|app\.js|processor\.py)", name)
        ensure(match and match[1] in known, "组件路径无效或未关联流程步骤。")
        text = files[name]
        ensure(hashlib.sha256(text.encode("utf-8")).hexdigest() == digest, name + " 的 SHA-256 与清单不符。")
        if match[2] == "index.html":
            ensure(text.strip(), name + " 表单页面为空。")
        elif match[2] == "app.js":
            node = shutil.which("node")
            ensure(node, "检查环境缺少 Node.js。")
            checked = subprocess.run([node, "--check", "--input-type=commonjs"], env={}, input=text.encode(),
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
            ensure(checked.returncode == 0, name + " JavaScript 语法错误。")
        elif match[2] == "processor.py":
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    compile(text, "<processor>", "exec", dont_inherit=True)
            except SyntaxError as error:
                raise NativeInvalid(f"{name} 第 {error.lineno} 行 Python 语法错误。") from None



def validate(root, visibility):
    files = sources(root)
    doc = parse(files, MANIFEST)
    if doc.get("apiVersion") == "humanbased.ai/v2":
        try:
            return validate_native(files, doc, visibility)
        except NativeInvalid as issue:
            raise Invalid(str(issue)) from None
    doc, gate, lock = (parse(files, path) for path in (MANIFEST, GATE, LOCK))
    steps = graph(doc, gate, visibility)
    expected = expected_files(steps, gate, lock)
    require(set(files) == expected, "项目文件与组件清单不符，请检查缺失或额外文件。")
    for name in sorted(files):
        if name.endswith("/form.yml"):
            schema = parse(files, name).get("schema", {})
            properties = schema.get("properties")
            require(schema.get("type") == "object" and isinstance(properties, dict) and properties
                    and all(field in properties for field in schema.get("required", [])),
                    name + " 请检查 schema.properties 和 required。")
        check_code(name, files[name])


def repository(root, visibility, base):
    campaigns = root / "campaigns"
    require(not campaigns.is_symlink(), "campaigns 路径不允许符号链接。")
    if base:
        require(re.fullmatch("[0-9a-f]{40}", base), "基线提交无效。")
        result = subprocess.run(["git", "diff", "--no-ext-diff", "--no-renames", "--name-only", "-z",
                                 base, "HEAD", "--"], cwd=root, timeout=30, check=True, capture_output=True)
        for path in result.stdout.split(b"\0"):
            if not path:
                continue
            match = re.fullmatch(rb"campaigns/([0-9a-f]{24})/.+", path)
            require(match and (campaigns / match[1].decode()).is_dir(),
                    "Campaign PR 只允许修改活动文件，不允许改动工作流或删除整个活动。")
    if not campaigns.exists() and not base:
        return 0  # Initial commit may contain only the trusted CI kit.
    require(campaigns.is_dir(), "缺少 campaigns 目录。")
    count = 0
    for candidate in campaigns.iterdir():
        require(PROJECT.fullmatch(candidate.name), "请检查 campaigns 目录中的项目编号。")
        validate(candidate, visibility)
        count += 1
    return count


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--visibility", choices=("public", "private"), required=True)
    cli.add_argument("--repository", action="store_true", help="Check campaigns/<project> under directory.")
    cli.add_argument("--base", help="For a PR, also check the diff against this trusted base SHA.")
    args = cli.parse_args()
    try:
        if args.repository:
            count = repository(args.directory, args.visibility, args.base)
        else:
            require(not args.base, "--base 须与 --repository 同时使用。")
            validate(args.directory, args.visibility)
            count = 1
    except Invalid as issue:
        sys.exit(str(issue))
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, RecursionError,
            OverflowError, KeyError, AttributeError):
        sys.exit("无法完成检查，请检查文件编码、配置结构与检查环境。")
    print(f"静态检查通过，已验证 {count} 个 Campaign。")


if __name__ == "__main__":
    main()
