"""Load the current RePlanBench dataset."""
from pathlib import Path
from bench_experiments.runner import load_instance as legacy_load
DATA = Path("replanbench/dataset/scenarios")
def load_case(path):
    inst = legacy_load(path)
    if "evaluation_plan" in inst:
        inst["v7_plan"] = inst.pop("evaluation_plan")
    return inst
