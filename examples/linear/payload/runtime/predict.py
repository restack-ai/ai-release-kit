"""Run the local model without network access. Example input: 3.5."""
import json
import sys
from pathlib import Path

from kit_linear import score

model = Path(__file__).resolve().parents[1] / "model" / "weights.json"
params = json.loads(model.read_text(encoding="utf-8"))
value = float(sys.argv[1])
print(f"score={score(value, **params):.3f}")
