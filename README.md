# PHP2Shell Bailout-Aware Fuzzing & Runtime Detection Engine

Reproducible research artifact repository for **"Bailout-Induced State Corruption in the PHP Zend Engine: Root-Cause Analysis, Invariant-Guided Fuzzing, and Runtime Detection of CVE-2026-109618 and CVE-2026-109619"**.

## Repository Structure
- `app/`: Testbed PHP application workloads across SAPIs (`mod_php`, `PHP-FPM`, `php-cgi`).
- `docker/` & `docker-compose.yml`: Reproducible container definitions for vulnerable (`8.4.26`/`8.5.11`) and patched (`8.4.27`/`8.4.28`) PHP baselines.
- `datasets/php2shell_full_telemetry.csv`: 12,000-sample multi-SAPI runtime telemetry dataset.
- `models/run_tdsc_experiments.py`: Deterministic benchmark harness reproducing RQ2–RQ4 (`F1 = 0.9820`, `AUC = 0.9998`, `FPR = 0.23%`, `Latency = 5.0 us`).
- `models/tdsc_experiment_results.json`: Verified evaluation outputs across classifiers and SAPI configurations.
- `models/plot_fig4.py`: Vector figure generator producing `fig4.pdf` (ROC/PR curves and SAPI latency distribution).

## Reproducing Results (RQ1–RQ4)

### 1. Environment Setup
```bash
git clone [https://github.com/idris0001/php2shell-ml-defense.git](https://github.com/idris0001/php2shell-ml-defense.git)
cd php2shell-ml-defense
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install numpy pandas scikit-learn matplotlib
