# Architecture

## Overview

The application is implemented in `VaultMirror_DigitalTwin.m`. The top-level function builds the MATLAB GUI; local functions in the same file hold GUI callbacks, pipeline stages, model implementations, plotting, and export logic. This keeps the current shared application state local to one script and lets the default dataset directory remain next to the entry point.

## Runtime flow

```text
GUI entry point
  └─ Data collection (read selected CSV or generate synthetic examples)
      └─ Preprocessing (cleaning, missing values, outliers, split, scaling)
          └─ Feature extraction (Fisher ranking, correlation, PCA)
              └─ Classification (five models and validation-weighted ensemble)
                  └─ Twin attack simulation and mitigation analysis
                      └─ Prediction and operational summaries
                          └─ Dashboard and HTML/CSV report export
```

Pipeline stages are represented by `vmS1_Collect` through `vmS7_Output`. `vmStep` manages stage execution and readiness; `vmRunAll` runs the complete sequence. Plot callbacks render the stage tabs and dashboard. `vmReport` writes the report and companion CSV files.

## Data

`VaultMirror_Datasets/` contains 15 synthetic CSV examples. `vmGenerateDatasets` constructs them from deterministic feature distributions and class-specific shifts, then injects missing values, duplicates, outliers, and label noise. Dataset names refer to public data schemas, not to source copies. The application also accepts a user-selected CSV with an `attack_label` and recognized feature columns.

The **Regenerate 15 Datasets** action writes the named examples in the selected data folder. Other CSV files in that folder are left untouched.

## Models and evaluation

The classification stage trains softmax regression, k-NN, Gaussian Naive Bayes, an MLP, and a random forest. It selects ensemble weights using a validation split, then reports metrics on the held-out test split. Since the bundled inputs are synthetic and generated from class-specific distributions, results are demonstrations of the application workflow, not evidence of real-world detection performance.

## Output

The HTML report embeds plots as base64 data and includes summaries for each pipeline stage. Four adjacent CSVs capture recommendations, live predictions, model results, and twin simulation results. Generated reports should be saved outside the repository or deliberately selected as examples under `Sample_Output/`.

## Browser edition

`web/` contains a separate static JavaScript implementation intended for Vercel's static hosting. Its browser pipeline mirrors the workflow at a demonstration level: CSV parsing, median imputation, percentile clipping, engineered features, a stratified split, Fisher ranking, five classifiers, a validation-weighted ensemble, scenario summaries, stream replay, and report export. It uses no API or database; uploaded data remains in the browser session. The HTML interface and analysis code are in `web/index.html` and `web/app.js`, and the static build copies the app and its bundled synthetic CSVs to `web/dist/`.

The browser implementation is a reimplementation and its outputs are not guaranteed to match MATLAB. It also simplifies the attack simulation and does not provide production security monitoring.
