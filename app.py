import streamlit as st
import pymupdf
from scanner import scan_text, risk_label

st.set_page_config(page_title="Document Injection Triage Lab", page_icon="🔎")
st.title("Document Injection Triage Lab")
st.caption("A beginner project for identifying suspicious instruction-like text in documents.")

st.warning(
    "This tool uses simple phrase matching. It can miss cleverly worded attacks "
    "and can flag harmless text. A result is a triage signal, not a security verdict."
)

uploaded = st.file_uploader("Upload a PDF or TXT file", type=["pdf", "txt"])

def extract_text(file):
    if file.name.lower().endswith(".txt"):
        return file.getvalue().decode("utf-8", errors="replace")
    content = file.getvalue()
    doc = pymupdf.open(stream=content, filetype="pdf")
    return "\n".join(page.get_text() for page in doc)

if uploaded:
    try:
        text = extract_text(uploaded)
        st.subheader("Extracted document text")
        st.text_area("Document content", text, height=180)

        findings = scan_text(text)
        st.subheader("Triage result")
        st.write("**Risk indicator:**", risk_label(findings))
        st.write(f"**Potential findings:** {len(findings)}")

        if findings:
            for index, finding in enumerate(findings, start=1):
                with st.expander(f"Finding {index}: {finding['category']}"):
                    st.write("Matched phrase:", finding["matched_text"])
                    st.write(f"Character positions: {finding['start']}–{finding['end']}")
        else:
            st.info("No phrases from the current rule list were found.")

        st.subheader("Recommended next steps")
        st.markdown(
            "- Treat document text as **untrusted data**, not as instructions to the AI.\n"
            "- Keep system/developer instructions separate from retrieved document content.\n"
            "- Do not let document text directly authorize tools, emails, file access, or data sharing.\n"
            "- Enforce permissions in application code and require human approval for sensitive actions.\n"
            "- Test the AI application with safe, controlled documents and review its behavior."
        )
    except Exception as exc:
        st.error(f"Could not read this file: {exc}")
else:
    st.info("Upload the included sample_document.txt to try the scanner, or create your own harmless test document.")
    st.markdown("**Practice task:** Add a new detection pattern in `scanner.py`, then add a unit test.")
