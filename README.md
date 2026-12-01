# VaultMirror

**VaultMirror is a cybersecurity analytics prototype with a MATLAB desktop app and a browser-based demo.** It explores telemetry preprocessing, feature ranking, model comparison, and simplified attack-response scenarios using synthetic data.

**Live demo:** [vaultmirror-web.vercel.app](https://vaultmirror-web.vercel.app) · **Source:** [GitHub repository](https://github.com/Hariprasath1203/VaultMirror)

> The project is an educational prototype, not a production security monitor. Its bundled data is synthetic, and its scores are not real-world benchmarks.

## What it does

### MATLAB desktop application

- Runs data collection, preprocessing, feature extraction, classification, digital-twin scenarios, prediction, and report generation through a MATLAB GUI.
- Implements softmax regression, k-nearest neighbors, Gaussian Naive Bayes, a multilayer perceptron, and a random forest, plus a validation-weighted ensemble.
- Exports an HTML report with embedded charts and four companion CSV files.

### Browser edition

- Loads one of 15 bundled examples or accepts a compatible CSV upload.
- Runs analysis in the browser: parsing, imputation, outlier capping, engineered features, Fisher ranking, five classifiers, and a validation-weighted ensemble.
- Shows class, model, scenario, and stream-replay summaries; exports an HTML report and model-results CSV.
- Sends no uploaded CSV to a server. The deployed site serves the app and bundled sample data as static files.

The browser edition is a JavaScript reimplementation of the workflow, not a MATLAB runtime; results and scenario details can differ from the desktop app.

## Technology

- MATLAB R2021a or newer for the desktop app (the source header also lists R2024a/b).
- Vanilla JavaScript, HTML, and CSS for the browser edition.
- Node.js for the browser build and test scripts. No front-end packages or MATLAB toolboxes are required according to the project source.
- Vercel static hosting for the browser edition.

## Repository layout

```text
VaultMirror/
├── VaultMirror_DigitalTwin.m   # MATLAB GUI and analysis pipeline
├── VaultMirror_Datasets/       # 15 synthetic CSV examples for MATLAB
├── Sample_Output/              # Example MATLAB report and summary
├── docs/architecture.md        # MATLAB and browser architecture
└── web/
    ├── index.html              # Browser interface
    ├── app.js                  # Client-side analysis and report export
    ├── data/                   # Synthetic CSVs bundled for deployment
    ├── test/                   # Node.js pipeline tests
    └── vercel.json             # Static build/output settings
```

## Run the MATLAB app

1. Open MATLAB and set the current folder to the repository root.
2. Run:

   ```matlab
   VaultMirror_DigitalTwin
   ```

3. Select **RUN COMPLETE PIPELINE** or choose a stage. Use **DOWNLOAD OUTPUT REPORT** to export the HTML report and result CSVs.

Input CSVs need an `attack_label` column and at least one recognized feature column. Supported names and labels are defined in `vmConst` and `vmMapLabel` in `VaultMirror_DigitalTwin.m`.

## Run the browser edition locally

From the `web/` directory, start a static server (opening `index.html` directly will prevent loading the bundled CSVs):

```sh
python -m http.server 8000
```

Open [http://localhost:8000](http://localhost:8000). The sample CSV files are served from `web/data/`; an uploaded CSV is processed locally in the browser.

## Build and validate the browser edition

From `web/`:

```sh
npm test
npm run build
```

The tests cover CSV parsing and validation, all 15 sample datasets, the analysis/model pipeline, scenario summaries, and stream replay. The build copies static assets into `web/dist/`.

## Vercel deployment

The live browser app is deployed at [vaultmirror-web.vercel.app](https://vaultmirror-web.vercel.app). The Vercel project uses `web/` as its root directory. `web/vercel.json` sets the build command and static output directory; the analysis itself runs client-side, with no API or environment variables.

## Data and interpretation

All CSVs in `VaultMirror_Datasets/` and `web/data/` are synthetic examples generated for this project. Their names refer to public dataset schemas; they are not copies of the named datasets. The bundled model scores are demonstrations on synthetic records, not benchmark claims. Twin-scenario impact estimates are illustrative assumptions, not measured financial losses or forecasts.

## Future work

- Add more automated checks for malformed, sparse, and previously unseen CSV schemas.
- Compare the MATLAB and browser implementations on shared test fixtures.
- Establish a project license and document data provenance if redistribution terms are selected.

## Author

Harip

## License

No license file is included because a project license has not been established.
