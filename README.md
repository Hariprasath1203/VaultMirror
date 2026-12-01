# VaultMirror

VaultMirror is a MATLAB desktop prototype for exploring cyber-risk analysis and digital-twin attack scenarios in financial systems. It takes labeled telemetry-style CSV data through preprocessing, feature analysis, model comparison, simulation, prediction, and report generation.

## Problem

Security teams need ways to explore how attack patterns may affect system components and operational risk. VaultMirror provides an interactive, self-contained environment for experimenting with those workflows using synthetic example data or a compatible CSV supplied by the user.

## Features

- GUI workflow for data collection, preprocessing, feature extraction, classification, attack simulation, prediction, and reporting.
- Base MATLAB implementations of softmax regression, k-nearest neighbors, Gaussian Naive Bayes, a multilayer perceptron, and a random forest, with a validation-weighted ensemble.
- Synthetic example data generation and support for user-supplied labeled CSVs.
- HTML report generation with embedded plots and companion CSV result files.

## Technologies

- MATLAB (the source header states MATLAB R2021a/b and R2024a/b compatibility).
- MATLAB base functions; the source states that no additional toolboxes are required.

GNU Octave 8+ is also mentioned in the source header, but the GUI workflow has not been verified here under Octave.

## Project layout

```text
VaultMirror/
├── VaultMirror_DigitalTwin.m   # GUI, pipeline, models, simulations, and reports
├── VaultMirror_Datasets/       # 15 small synthetic example datasets
├── Sample_Output/              # Example report and dataset summary
├── docs/                        # Architecture notes
├── README.md
└── .gitignore
```

The implementation is intentionally kept in one MATLAB file because its local functions share application state and the dataset folder is resolved relative to the script. See [docs/architecture.md](docs/architecture.md) for the pipeline overview.

The separate browser edition in `web/` supports selecting a bundled example, uploading a compatible CSV, running client-side analysis, and exporting a report. It is a new browser implementation, not a way to run the MATLAB GUI on Vercel. See [web/README.md](web/README.md) for its local and Vercel setup.

## Installation

1. Install MATLAB R2021a or newer.
2. Clone or download this repository.
3. Open MATLAB and set the current folder to the repository root.

No package installation step is required. The source states that no extra MATLAB toolboxes are needed.

## Run

Run this in MATLAB:

```matlab
VaultMirror_DigitalTwin
```

Choose **RUN COMPLETE PIPELINE** to run all stages, or select an individual stage. Use **DOWNLOAD OUTPUT REPORT** to save an HTML report and four companion CSVs. Reports created in the repository root are ignored by Git; keep examples you want to share in `Sample_Output/`.

Input CSVs need an `attack_label` column and at least one supported feature column. The feature names and recognized labels are defined in `vmConst` and `vmMapLabel` in `VaultMirror_DigitalTwin.m`.

## Data and sample output

All files in `VaultMirror_Datasets/` are synthetic records generated for this project. Their names and reference labels describe public dataset schemas; these files are not copies of the named datasets and their model scores are not benchmark results for those datasets.

`Sample_Output/` contains an example HTML report and a CSV summary produced by the application. The summary shows the application's output on synthetic examples and should not be read as a claim about real-world model performance.

## Validation

The MATLAB entry point includes a `selftest` mode that runs the pipeline against the first available example CSV and writes an HTML report. Example:

```matlab
VaultMirror_DigitalTwin('selftest', fullfile(tempdir, 'VaultMirror_SelfTest_Report.html'))
```

The browser edition has a Node.js test suite. From `web/`, run `npm test`; its static build can be produced with `npm run build`.

## Future improvements

- Split the large application file into testable MATLAB packages while preserving the current workflow.
- Add automated checks for input schemas, model behavior, and generated report contents.
- Add a documented license and dataset provenance if redistribution terms are established.

## Author

Harip

## License

No license file is included because a project license has not been established. Add one before inviting others to reuse or redistribute the project.
