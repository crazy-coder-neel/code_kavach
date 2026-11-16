backend/
├── main.py                          # ⚡ Main FastAPI Application & HTTP Gateway
├── requirements.txt                 # Production dependencies (FastAPI, Scikit-Learn, Joblib)
│
├── feat_1_scan/                     # 🔍 Layer 1: Static AST & ML Scanning Engine
│   ├── analyzer.py                  # Core AST Visitor, constant folding & taint tracker
│   ├── ml_detector.py               # CPU ML inference engine (< 1.2ms)
│   ├── train_model.py               # Deterministic training script for the ML model
│   ├── signals.py                   # Regex patterns for secrets, shells & network destinations
│   ├── capabilities.py              # Capability permission boundaries
│   ├── dependency_instructions.py   # Supply-chain & typosquatting package checks
│   └── models/
│       ├── classifier.joblib        # The 99.4 KB trained Scikit-Learn model bundle
│       └── m2_injection.joblib      # M2 prompt-injection text classifier
│
├── feat_2_results/                  # 📐 Layer 3: Risk Math & Explainable AI (XAI)
│   ├── scoring.py                   # Judea Pearl Noisy-OR Aggregator & Severity Floor
│   ├── results.py                   # Finding assembler & curated remediation catalog
│   └── explain.py                   # Synthesizes XAI Decision Cards & 17-step runtime trace
│
├── feat_3_ml/                       # 🧪 Synthetic ML Training Data Generators
│   └── generators.py                # Deterministic training sample generators (zero LLMs)
│
├── feat_5_evaluation/               # 📊 Benchmarking & Accuracy Grading
│   ├── evaluate.py                  # Precision, Recall, and F1 calculation runner
│   └── judge_report.py              # Generates formatted evaluation reports for judges
│
├── feat_6_runtime/                  # 🛡️ Runtime Execution, Cache & Tamper-Proof Audit
│   ├── runtime.py                   # SHA-256 LRU Cache (8 MB) & Multi-turn session cascades
│   ├── audit.py                     # Cryptographic SHA-256 Hash Chain (Internal Blockchain)
│   ├── contract.py                  # Fixed 6-field JSON schema validator
│   ├── metrics.py                   # Prometheus latency histograms (P50, P90, P95)
│   ├── versions.py                  # Engine (0.5.0-scoring), Rules, and Policy version constants
│   └── test_*.py                    # Complete unit test suite (rules, scoring, contracts)
│
└── feat_7_governance/               # 🏛️ Compliance & Model Cards
    ├── report.py                    # Responsible AI (RAI) and Model Card generator
    ├── catalogue.py                 # Full 9-category vulnerability taxonomy catalog