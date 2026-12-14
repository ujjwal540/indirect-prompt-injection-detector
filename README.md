# Document Injection Triage Lab

A small beginner project for learning how to inspect uploaded documents for suspicious instruction-like text.

## What it does

1. Accepts a PDF or TXT file.
2. Extracts text using PyMuPDF.
3. Searches for a few suspicious instruction patterns.
4. Displays findings and basic triage guidance.

## Important limitation

This is **not** a reliable prompt-injection detector and does not test whether an LLM will obey the document. It is a simple rule-based triage exercise. It can produce false positives and false negatives. Real security requires testing the complete AI application, access controls, tool restrictions, and human approval for sensitive actions.

## Setup in VS Code (Windows)

Open this folder in VS Code, then open Terminal > New Terminal.

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, use Command Prompt and run:

```bat
.venv\Scripts\activate.bat
```

## Run the app

```powershell
python -m streamlit run app.py
```

Streamlit opens the app in your browser. Upload `sample_document.txt`.

## Run tests

```powershell
python -m pytest -q
```

## Practice tasks

1. Add a pattern for instructions that ask an AI to change its role.
2. Add a test for that pattern.
3. Create a normal document and confirm that it does not trigger the current rules.
4. Explain why phrase matching alone cannot prove a document is safe.
5. Write a short remediation plan for an AI system that reads untrusted documents.

## Interview explanation

"I built a document triage tool. It extracts PDF text with PyMuPDF and flags instruction-like phrases for manual review. It is only a first-pass heuristic, not a complete detector. To secure the AI application, I would treat retrieved content as untrusted data, enforce access controls outside the model, restrict tools, require approval for sensitive actions, and test the full workflow."
