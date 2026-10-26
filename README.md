# Ghost Data Still Exists — deletion audit agent

## Setup and run

Requirements: Python 3.10 or newer. No third-party Python packages or API credentials are required for the core pipeline.

1. Unzip the source package.
2. Place the challenge-provided `dataset/` folder beside the `code/` folder (the dataset is intentionally excluded from the source ZIP).
3. From that project directory, run:

   ```sh
   python3 code/main.py
   ```

   The agent reads deletion requests and evidence under `dataset/` and writes `output.csv` in the project directory. Optional environment variables `DATASET_DIR`, `REQUESTS_CSV`, and `OUTPUT_CSV` select alternate paths.
4. To run the evaluation workflow, run:

   ```sh
   python3 code/evaluation/main.py
   ```

   It benchmarks 32 labeled sample cases and validates the complete output structure. See `code/evaluation/evaluation_report.md` for measured performance and known limitations.

## Approach overview

This is a deterministic, evidence-grounded audit pipeline. It resolves current and historical identifiers, reads structured and semi-structured evidence (including nested JSON, SQL snapshots, logs, and handover text), and applies the supplied deletion rules across relevant systems. It tracks active data flows and retention constraints, filters evidence by its time relative to each audit, and emits a status plus ordered remediation or verification steps in the required CSV schema.

On macOS, `code/ocr_evidence.swift` uses Vision and PDFKit to extract text from screenshots and scanned PDFs on the first run. Searchable PDFs can use `pdftotext` or `pdfplumber` when installed. OCR cache files are generated locally and are not part of the source package. Without macOS Vision, structured evidence and searchable text are still processed.

## Project contents

- `code/main.py` — prediction pipeline and CSV generation
- `code/ocr_evidence.swift` — optional macOS OCR helper
- `code/evaluation/main.py` — sample benchmark and full-output validation
- `code/evaluation/evaluation_report.md` — benchmark results and limitations
- `code/evaluation/usage_report.md` — model/API usage notes

The ZIP contains the complete source and evaluation workflow but not the challenge dataset, generated predictions, caches, or Python bytecode. Keep the provided `dataset/` directory alongside the code when running it.
