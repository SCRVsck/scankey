import base64, os
b64 = open(r"D:\P\Scankey\_b64.txt").read().strip()
raw = base64.b64decode(b64).decode("utf-8")
with open(r"D:\P\Scankey\scankey\cli.py", "w", encoding="utf-8") as f:
    f.write(raw)
print("cli.py written, lines:", raw.count(chr(10)))
