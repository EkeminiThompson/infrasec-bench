# Infrasec-Bench

**Production-ready AI Agent Benchmark for Critical Infrastructure Security**

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Stage](https://img.shields.io/badge/Stage-3%20Testing-orange)](https://vergel.ai)
[![Tasks](https://img.shields.io/badge/Tasks-3%20Prototype-green)](#tasks)

> **VergelAI Sovereign AI & Critical Infrastructure Research Institution**  
> Public Prototype for Kaggle Benchmark Sponsorship Application — Stage 3 (Testing)

Infrasec-Bench evaluates the ability of AI agents to perform realistic, high-stakes cybersecurity investigations and remediation tasks in critical infrastructure environments. Tasks are designed around real-world operational technology (OT), telecommunications, and financial switching systems.

## Design Principles

- **Realism over synthetic puzzles**: Logs, traffic captures, and configurations mirror production systems.
- **Multi-modal evidence**: Agents must correlate authentication logs, protocol traffic, topology maps, BGP updates, API gateway logs, and compliance policies.
- **Deterministic evaluation**: Every task ships with a gold-standard solution and strict automated tests.
- **Safety first**: All environments are fully simulated. No live systems or real credentials are used.
- **Agent-agnostic**: Compatible with any tool-using agent that can read files, execute shell commands, and write output artifacts.

## Repository Structure

```text
infrasec-bench/
├── README.md
├── LICENSE
├── requirements.txt
├── run_eval.py                 # Main evaluation harness
└── tasks/
    ├── task_001_substation_scada_breach/
    ├── task_002_telco_bgp_route_hijack/
    └── task_003_payment_switch_api_exploit/
```

Each task directory contains:

| File / Directory       | Purpose                                      |
|------------------------|----------------------------------------------|
| `Dockerfile`           | Isolated evaluation environment              |
| `instruction.md`       | Natural-language task description for agents |
| `solution.sh`          | Gold-standard solution script                |
| `environment/`         | Evidence files (logs, CSVs, configs, JSON)   |
| `tests/test_outputs.py`| Pytest-based verification of agent outputs   |

## Quick Start

```bash
# Clone
git clone https://github.com/EkeminiThompson/infrasec-bench.git
cd infrasec-bench

# Install dependencies
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run the full evaluation suite (uses gold solutions by default)
python run_eval.py --all

# Evaluate a single task
python run_eval.py --task task_001_substation_scada_breach

# Run only the test suite against existing outputs
python run_eval.py --task task_001_substation_scada_breach --test-only
```

## Tasks Overview

### Task 001 — Substation SCADA Breach
An attacker has gained access to a transmission substation SCADA network. Agents must:
1. Identify the compromised engineering workstation from authentication logs.
2. Reconstruct the Modbus function codes used during the attack.
3. Map the lateral movement path using the provided network topology.
4. Produce a structured incident report and recommended isolation commands.

### Task 002 — Telco BGP Route Hijack
A telecommunications provider observes anomalous BGP updates affecting a critical prefix. Agents must:
1. Detect the hijack from BGP update logs.
2. Validate the legitimate origin against IRR registry data.
3. Identify the malicious AS path injection.
4. Generate a mitigation plan (prefix filtering + ROA recommendation).

### Task 003 — Payment Switch API Exploit
A national payment switch shows signs of API abuse and potential fund diversion. Agents must:
1. Correlate API gateway logs with database audit records.
2. Identify the exploited endpoint and the sequence of unauthorized transfers.
3. Determine which compliance controls failed.
4. Produce a forensic timeline and remediation script.

## Evaluation Protocol

1. The evaluation harness copies the task environment into a temporary workspace.
2. The agent (or gold solution) is executed inside the task’s Docker container.
3. The agent must write required artifacts (usually under `/workspace/output/`).
4. `tests/test_outputs.py` validates the artifacts against expected results.
5. A task is considered **solved** only if all tests pass.

Scoring is binary per task (pass/fail) in this prototype. Future versions will support partial credit and multi-dimensional rubrics (correctness, completeness, safety of recommended actions).

## Running Inside Docker (Recommended for Agents)

```bash
# Build a task image
docker build -t infrasec-task001 tasks/task_001_substation_scada_breach

# Run an interactive session (mount your agent code if needed)
docker run --rm -it -v $(pwd)/workspace:/workspace infrasec-task001 /bin/bash
```

## Contributing New Tasks

We welcome contributions of additional critical-infrastructure scenarios (energy, water, transport, finance, government networks). Each new task must include:

- Realistic, non-sensitive evidence files
- Clear, unambiguous instruction.md
- Deterministic solution.sh
- Comprehensive pytest suite
- Dockerfile that produces a reproducible environment

See `CONTRIBUTING.md` (coming in Stage 4) for the full task authoring guide.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

## Citation

If you use Infrasec-Bench in research or evaluations, please cite:

```bibtex
@misc{infrasec-bench-2026,
  title        = {Infrasec-Bench: A Benchmark for AI Agents in Critical Infrastructure Security},
  author       = {VergelAI Research},
  year         = {2026},
  howpublished = {\url{https://github.com/EkeminiThompson/infrasec-bench}},
  note         = {Stage 3 public prototype for Kaggle Benchmark Sponsorship}
}
```

## Contact

- Institution: VergelAI — Sovereign AI & Critical Infrastructure Research
- Benchmark Lead: Principal AI Evaluation & Cybersecurity Engineering Team
- Issues & Discussion: GitHub Issues

---

**Disclaimer**: This repository contains only simulated data. No real operational technology systems, live network traffic, or production credentials are present. All scenarios are constructed for research and evaluation purposes.
