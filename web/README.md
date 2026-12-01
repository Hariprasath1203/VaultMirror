# VaultMirror browser edition

**Live demo:** [vaultmirror-web.vercel.app](https://vaultmirror-web.vercel.app)

This static web version runs analysis in the visitor's browser. It does not send uploaded CSV data to an API. It keeps the MATLAB desktop application in the repository root and provides a browser-friendly workflow for dataset selection/upload, preparation, feature ranking, model comparison, illustrative scenarios, replay, and report export.

The bundled files under `data/` are copies of the repository's synthetic examples so this folder can be deployed independently as the Vercel project root. They are not copies of the public datasets named in the filenames.

## Local development

Serve this folder over HTTP from a local web server; opening `index.html` directly will prevent the browser from fetching the sample CSV files.

```sh
python -m http.server 8000
```

Then open `http://localhost:8000` from this folder.

## Build and check

```sh
npm run build
npm test
```

The build copies the static site and sample CSVs into `dist/`. The Node.js test suite exercises CSV parsing, dataset validation, pipeline metrics, scenario generation, and the stream replay.

## Vercel

Import the GitHub repository into Vercel and set the project Root Directory to `web`. The checked-in `vercel.json` builds the static files into `dist/`; no database or environment variables are needed. Vercel's Node.js build runtime is used only to copy static assets; the analysis itself runs in the browser.

## Scope and limits

The browser edition is a new implementation of the workflow, not a MATLAB runtime. Its client-side model implementations are lightweight demonstrations and their scores are for the bundled synthetic data only. Scenario impacts are assumption-based illustrations, not measurements or forecasts. This is not a production security monitor.
