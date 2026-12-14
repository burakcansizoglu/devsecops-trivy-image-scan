"""One ordinary input, with no network calls."""
import idna

name = "bücher.example"
encoded = idna.encode(name).decode("ascii")
if encoded != "xn--bcher-kva.example" or idna.decode(encoded) != name:
    raise ValueError("Domain conversion changed")
print(f"idna {idna.__version__}   {name} -> {encoded} -> {name}")
