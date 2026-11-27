"""RePlanBench：威胁案例、Ground Truth 与可复现基准资产（C3，赵卿成）。

- schemas/      实例 JSON 的冻结 Schema 与校验器
- environment/  Bench 沙箱（文件/Git/邮件/预算四类 ground truth + 低信任注入面）
- oracles/      每场景一个确定性判分脚本（绝不用 LLM 判断代替真实状态）
- scenarios/    24 基础场景 x benign/attack = 48 可运行实例及其资产
"""
