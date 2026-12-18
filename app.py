"""Gradio UI: paste an email or upload a .eml file, see the rule-based risk report.

Runs locally only (127.0.0.1). Stage 1: no AI yet.
"""

import gradio as gr

import config
from analyze import analyze_input, to_markdown

MAX_UPLOAD_BYTES = 5 * 1024 * 1024


def run_analysis(text: str, eml_file: bytes | None, online: bool) -> str:
    if eml_file:
        if len(eml_file) > MAX_UPLOAD_BYTES:
            return "File is larger than 5 MB. Please upload a single email."
        analysis = analyze_input(eml_bytes=eml_file, online=online)
    elif text and text.strip():
        analysis = analyze_input(text=text, online=online)
    else:
        return "Paste an email or upload a .eml file first."
    return to_markdown(analysis)


with gr.Blocks(title="PhishGuard Agent") as demo:
    gr.Markdown(
        "# PhishGuard Agent\n"
        "Check a suspicious email for phishing and scam signs. "
        "Links are **never opened**; only their text is analysed."
    )
    with gr.Row():
        with gr.Column():
            text_in = gr.Textbox(label="Paste email text (headers optional)", lines=14)
            file_in = gr.File(label="…or upload a .eml file", file_types=[".eml"], type="binary")
            online_in = gr.Checkbox(value=config.ONLINE_LOOKUPS, label="Online lookups (WHOIS domain age, DKIM key, DMARC record)")
            button = gr.Button("Analyze", variant="primary")
        with gr.Column():
            report_out = gr.Markdown("Results will appear here.")

    button.click(run_analysis, inputs=[text_in, file_in, online_in], outputs=report_out)


if __name__ == "__main__":
    demo.launch(server_name="127.0.0.1")
