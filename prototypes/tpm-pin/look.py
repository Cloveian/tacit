import sys
p = open(sys.argv[1], "rb").read()
s = open("secret", "rb").read()
seen = lambda b: "SEEN" if b in p else "not seen"
print(f"  {len(p)} bytes captured, PIN {seen(b'2468')}, secret {seen(s)}")
