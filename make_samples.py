"""Creates sample TXT / DOCX / PPTX files for testing."""
import os
from docx import Document
from pptx import Presentation


def make_samples(folder="sample_files"):
    """Creates the samples once; existing files are kept so the hashes shown
    in the presentation stay the same."""
    os.makedirs(folder, exist_ok=True)
    names = ("sample.txt", "sample.docx", "sample.pptx")
    if all(os.path.exists(os.path.join(folder, n)) for n in names):
        return tuple(os.path.join(folder, n) for n in names)
    txt = os.path.join(folder, "sample.txt")
    with open(txt, "w", encoding="utf-8") as f:
        f.write("Secure File Protection - sample text file.\n" * 200)

    docx = os.path.join(folder, "sample.docx")
    d = Document()
    d.add_heading("Secret Report", 0)
    for i in range(30):
        d.add_paragraph(f"Paragraph {i}: confidential content of the Word document.")
    d.save(docx)

    pptx = os.path.join(folder, "sample.pptx")
    p = Presentation()
    for i in range(5):
        s = p.slides.add_slide(p.slide_layouts[1])
        s.shapes.title.text = f"Confidential slide {i+1}"
        s.placeholders[1].text = "Only the authorized user may read this."
    p.save(pptx)
    return txt, docx, pptx


if __name__ == "__main__":
    print(make_samples())
