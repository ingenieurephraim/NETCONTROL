from __future__ import annotations

from io import BytesIO
from xml.sax.saxutils import escape

import qrcode
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer, Table, TableStyle,
)
from reportlab.lib.utils import ImageReader


def build_voucher_pdf(*, plan_name: str, vouchers: list[dict], currency: str = "USD") -> bytes:
    """Create printable voucher cards. QR payload is the one-time voucher code."""
    if not vouchers or len(vouchers) > 500:
        raise ValueError("PDF must contain between 1 and 500 vouchers")
    output = BytesIO()
    page_w, page_h = A4
    margin = 10 * mm
    doc = BaseDocTemplate(output, pagesize=A4, rightMargin=margin, leftMargin=margin,
                          topMargin=13 * mm, bottomMargin=10 * mm,
                          title="NETCONTROL - Tickets Hotspot")
    frame = Frame(margin, 10 * mm, page_w - 2 * margin, page_h - 23 * mm,
                  leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate(id="tickets", frames=[frame])])
    styles = getSampleStyleSheet()
    brand = ParagraphStyle("Brand", parent=styles["Heading3"], fontName="Helvetica-Bold",
                           fontSize=9, leading=11, textColor=colors.HexColor("#15324b"), spaceAfter=2)
    plan = ParagraphStyle("Plan", parent=styles["Normal"], fontSize=8, leading=10,
                          textColor=colors.HexColor("#526477"))
    code_style = ParagraphStyle("Code", parent=styles["Heading2"], fontName="Courier-Bold",
                                fontSize=11, leading=13, alignment=1, textColor=colors.HexColor("#111827"))
    hint = ParagraphStyle("Hint", parent=styles["Normal"], fontSize=6.5, leading=8,
                          alignment=1, textColor=colors.HexColor("#64748b"))
    cards = []
    for item in vouchers:
        code = str(item["code"]).strip().upper()
        qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M,
                           box_size=3, border=1)
        qr.add_data(code)
        qr.make(fit=True)
        qr_img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
        qr_buf = BytesIO(); qr_img.save(qr_buf, format="PNG"); qr_buf.seek(0)
        qr_flow = __import__("reportlab.platypus", fromlist=["Image"]).Image(qr_buf, width=23*mm, height=23*mm)
        inner = Table([[Paragraph("NETCONTROL · WI-FI", brand)],
                       [Paragraph(escape(plan_name), plan)],
                       [Spacer(1, 2*mm)],
                       [Paragraph(escape(code), code_style)],
                       [Paragraph("Scannez le QR ou saisissez ce code sur le portail captif.", hint)]],
                      colWidths=[40*mm])
        inner.setStyle(TableStyle([("ALIGN", (0,0), (-1,-1), "CENTER"),
                                   ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
                                   ("LEFTPADDING", (0,0), (-1,-1), 1),
                                   ("RIGHTPADDING", (0,0), (-1,-1), 1),
                                   ("TOPPADDING", (0,0), (-1,-1), 1),
                                   ("BOTTOMPADDING", (0,0), (-1,-1), 1)]))
        card = Table([[inner, qr_flow]], colWidths=[43*mm, 25*mm], rowHeights=[31*mm])
        card.setStyle(TableStyle([("BOX", (0,0), (-1,-1), .65, colors.HexColor("#9aabba")),
                                  ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
                                  ("ALIGN", (0,0), (-1,-1), "CENTER"),
                                  ("LEFTPADDING", (0,0), (-1,-1), 2*mm),
                                  ("RIGHTPADDING", (0,0), (-1,-1), 2*mm),
                                  ("TOPPADDING", (0,0), (-1,-1), 1*mm),
                                  ("BOTTOMPADDING", (0,0), (-1,-1), 1*mm)]))
        cards.append(card)
    rows = []
    for i in range(0, len(cards), 2):
        rows.append([cards[i], cards[i+1] if i+1 < len(cards) else ""])
    grid = Table(rows, colWidths=[(page_w-2*margin)/2]*2, hAlign="LEFT")
    grid.setStyle(TableStyle([("VALIGN", (0,0), (-1,-1), "MIDDLE"),
                              ("LEFTPADDING", (0,0), (-1,-1), 2*mm),
                              ("RIGHTPADDING", (0,0), (-1,-1), 2*mm),
                              ("TOPPADDING", (0,0), (-1,-1), 2*mm),
                              ("BOTTOMPADDING", (0,0), (-1,-1), 2*mm)]))
    doc.build([grid])
    return output.getvalue()
