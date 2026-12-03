# `cyber_ids`: AI-Powered Cyberattack Detection & Threat Intelligence

`cyber_ids` is a modular Intrusion Detection & Threat Intelligence System built with clean Object-Oriented Programming (OOP) principles, ML classifiers (`RandomForest`, `XGBoost`), SHAP explainability, and heuristic rule detectors.

---

## 1. Quick Start

Execute all commands from the project root:

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. (Optional) Train models (pretrained artifacts already exist in models/)
python -m src.training.train

# 3. Start the FastAPI backend
uvicorn api.main:app --reload

# 4. Launch the Streamlit dashboard UI (in a separate terminal)
streamlit run ui/app.py

# 5. Run unit tests
pytest -q
```

---

## 2. OOP Design (Teacher Walkthrough)

Every core component maps cleanly to a fundamental OOP concept:

| OOP Concept | Where & How It Is Implemented |
|---|---|
| **Abstraction** | `BaseDetector(ABC)` in `src/detectors/base.py` defines `_fit()`, `_score()`, `_attack_type()`. `ScoringStrategy(ABC)` in `src/scoring/strategies.py` defines `combine()`. `BaseAttack(ABC)` in `attacks/attack_base.py` defines `run()`. |
| **Encapsulation** | `FeaturePipeline` (`_columns`, `_pipeline`, `_fitted`), `BaseDetector` (`_name`, `_is_fitted`), `ThreatEngine` (`set_strategy()`, `set_threshold()`), `IPReputationTracker`, and `ThreatIntelStore` protect internal state behind clean methods and read-only `@property` getters. |
| **Inheritance** | Clean two-branch hierarchy from `BaseDetector`: `MLDetector` (`RandomForestDetector`, `XGBoostDetector`) and `RuleBasedDetector` (`DoSDetector`, `PortScanDetector`, `BruteForceDetector`). Similarly, all 6 attack simulators inherit localhost safety checks and `send_telemetry()` from `BaseAttack`. |
| **Polymorphism** | `ThreatEngine.analyze()` iterates over `self._detectors` and calls `.score()`, `.attack_type()`, and `.explain()` uniformly without `if/elif` type checks. `ScoringStrategy.combine()` swaps `WeightedAverage`, `MaxScore`, and `MajorityVote` at runtime. |
| **Composition (HAS-A)** | `ThreatEngine` HAS-A `FeaturePipeline`, HAS-A `list[BaseDetector]`, and HAS-A `ScoringStrategy`. `StreamRunner` HAS-A `ThreatEngine` and HAS-A `FlowAggregator`. |
| **Factory Pattern** | `DetectorFactory.create(key)` / `DetectorFactory.get_strategy(name)` in `src/detectors/factory.py` and `Alert.create()` in `src/engine/alert.py` (deriving `HIGH`/`MEDIUM`/`LOW` severity automatically). |

### Detector Class Hierarchy

```text
BaseDetector (ABC)
├── MLDetector (shared fit, predict_proba score, SHAP explain)
│   ├── RandomForestDetector
│   └── XGBoostDetector
└── RuleBasedDetector (no training required; is_fitted = True)
    ├── DoSDetector
    ├── PortScanDetector
    └── BruteForceDetector
```

---

## 3. Live Testing Demo (Localhost Only)

All attack scripts enforce `target in {"127.0.0.1", "localhost", "::1"}` inside `BaseAttack._check_target()`.

```bash
# Terminal 1 — FastAPI backend
uvicorn api.main:app --reload

# Terminal 2 — Toy Flask target app (http://127.0.0.1:5000)
python -m target_app.app

# Terminal 3 — Streamlit UI → open "Live monitor" → click "Start capture"
streamlit run ui/app.py

# Terminal 4 (optional CLI, or trigger directly from the UI Attack Simulator)
python -m attacks.run_attack --type dos --duration 10
```

---

## 4. Folder Structure

```text
config.py                   # Central paths, attack classes, thresholds, weights
src/
  core/                     # FlowBatch dataclass & custom exceptions
  data/                     # CICIDS2017 CSV loader & label mapping
  features/                 # FeaturePipeline (median imputer + standard scaler)
  detectors/                # BaseDetector, MLDetector, RuleBasedDetector, DetectorFactory
  scoring/                  # WeightedAverage, MaxScore, MajorityVote strategies
  engine/                   # ThreatEngine & Alert
  training/                 # train.py & evaluate.py
api/                        # FastAPI REST endpoints & Pydantic schemas
ui/                         # Streamlit multipage app (st.navigation) & APIClient
live/                       # FlowAggregator & background StreamRunner
target_app/                 # Localhost Flask test app
attacks/                    # BaseAttack + 6 localhost attack simulators
threat_intel/               # IPReputationTracker, ThreatIntelStore (SQLite), MITRE map
tests/                      # pytest unit & integration tests
```
