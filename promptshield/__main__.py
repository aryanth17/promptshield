"""Usage: python -m promptshield "text to scan" """
import json
import sys
from .shield import PromptShield

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit('usage: python -m promptshield "prompt text"')
    print(json.dumps(PromptShield().scan(" ".join(sys.argv[1:])).to_dict(), indent=2))
