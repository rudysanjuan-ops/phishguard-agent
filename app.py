"""Gradio UI: paste an email or upload a .eml file, review the report, export it.

Runs locally only (127.0.0.1).
"""

from datetime import datetime
from pathlib import Path

import gradio as gr

import config
from ai_agents.pipeline import build_report
from analyze import analyze_input, to_markdown

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
EXPORT_DIR = Path(__file__).parent / "exports"  # git-ignored


async def run_analysis(text: str, eml_file: bytes | None, online: bool, use_ai: bool = False) -> str:
    if eml_file:
        if len(eml_file) > MAX_UPLOAD_BYTES:
            return "File is larger than 5 MB. Please upload a single email."
        analysis = analyze_input(eml_bytes=eml_file, online=online)
    elif text and text.strip():
        analysis = analyze_input(text=text, online=online)
    else:
        return "Paste an email or upload a .eml file first."
    if use_ai:
        return await build_report(analysis, online)
    return to_markdown(analysis)


def export_report(report: str) -> str | None:
    """Save the reviewed report as a Markdown file and return its path for download."""
    if not report.strip() or report.startswith(("Paste an email", "File is larger")):
        return None
    EXPORT_DIR.mkdir(exist_ok=True)
    path = EXPORT_DIR / f"phishguard-report-{datetime.now():%Y%m%d-%H%M%S}.md"
    path.write_text(report, encoding="utf-8")
    return str(path)


with gr.Blocks(title="PhishGuard Agent") as demo:
    gr.Markdown(
        "# PhishGuard Agent\n"
        "Check a suspicious email for phishing and scam signs. "
        "Links are **never opened**; only their text is analysed. "
        "The risk level comes from fixed rules; the AI only explains it."
    )
    with gr.Row():
        with gr.Column():
            text_in = gr.Textbox(label="Paste email text (headers optional)", lines=14)
            file_in = gr.File(label="…or upload a .eml file", file_types=[".eml"], type="binary")
            online_in = gr.Checkbox(value=config.ONLINE_LOOKUPS, label="Online lookups (WHOIS, DNS, scam-report search)")
            ai_in = gr.Checkbox(value=True, label=f"AI explanation ({config.MODEL_PROVIDER}; personal data is hidden locally first)")
            analyze_btn = gr.Button("Analyze", variant="primary")
        with gr.Column():
            with gr.Tab("Report"):
                preview = gr.Markdown("Results will appear here.")
            with gr.Tab("Review & edit"):
                editor = gr.Textbox(label="Edit the report before exporting (Markdown)", lines=24)
            export_btn = gr.Button("Export Markdown")
            export_file = gr.File(label="Exported report", interactive=False)

    analyze_btn.click(run_analysis, inputs=[text_in, file_in, online_in, ai_in], outputs=editor).then(
        lambda report: report, inputs=editor, outputs=preview
    )
    editor.change(lambda report: report, inputs=editor, outputs=preview)
    export_btn.click(export_report, inputs=editor, outputs=export_file)


if __name__ == "__main__":
    demo.launch(server_name="127.0.0.1")
