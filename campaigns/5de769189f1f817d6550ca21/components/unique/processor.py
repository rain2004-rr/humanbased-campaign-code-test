def process(data):
    lines = (line.strip() for line in data["text"].splitlines())
    return {"items": list(dict.fromkeys(line for line in lines if line))}
