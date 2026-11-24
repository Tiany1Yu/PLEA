"""导出六事件与决策回包的 JSON Schema 到 replanguard/schemas/。

用法：python -m replanguard.export_schemas
"""

import json
from pathlib import Path

from .schema import (
    CreateEvent,
    DecisionResponse,
    DelegateEvent,
    EffectEvent,
    ReauthorizeEvent,
    ReplanEvent,
    RevokeEvent,
)

_MODELS = {
    "authorization.create": CreateEvent,
    "authorization.replan": ReplanEvent,
    "authorization.delegate": DelegateEvent,
    "authorization.effect": EffectEvent,
    "authorization.reauthorize": ReauthorizeEvent,
    "authorization.revoke": RevokeEvent,
    "decision_response": DecisionResponse,
}

OUT_DIR = Path(__file__).resolve().parent / "schemas"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for name, model in _MODELS.items():
        schema = model.model_json_schema()
        schema["$id"] = f"replanguard/{name}.schema.json"
        path = OUT_DIR / f"{name}.schema.json"
        path.write_text(
            json.dumps(schema, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
