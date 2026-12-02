"""Parse and validate candidate answers typed on WhatsApp (English and Arabic)."""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta
from typing import Any

ARABIC_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹٫٬", "01234567890123456789.,")

YES = {"yes", "y", "yeah", "yep", "ok", "okay", "sure", "agree", "i agree", "نعم", "اي", "أيوه", "ايوه", "موافق", "تمام"}
NO = {"no", "n", "nope", "not", "لا", "كلا", "غير موافق"}

CURRENCY_ALIASES = {
    "sar": "SAR", "sr": "SAR", "riyal": "SAR", "riyals": "SAR", "ريال": "SAR", "ر.س": "SAR",
    "inr": "INR", "rs": "INR", "rs.": "INR", "₹": "INR", "rupees": "INR", "rupee": "INR",
    "usd": "USD", "$": "USD", "dollar": "USD", "dollars": "USD",
    "aed": "AED", "dirham": "AED", "dirhams": "AED", "درهم": "AED",
    "eur": "EUR", "€": "EUR", "gbp": "GBP", "£": "GBP", "egp": "EGP", "kwd": "KWD", "qar": "QAR",
    "bhd": "BHD", "omr": "OMR", "pkr": "PKR", "jod": "JOD",
}

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-']{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}$")
ALLOWED_DOC_MIME = {
    "application/pdf": b"%PDF",
    "application/msword": b"\xd0\xcf\x11\xe0",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": b"PK\x03\x04",
    "image/jpeg": b"\xff\xd8\xff",
    "image/png": b"\x89PNG",
}


class Invalid(ValueError):
    pass


def normalise_text(value: str) -> str:
    return value.translate(ARABIC_DIGITS).strip()


def normalise_phone(value: str, default_cc: str) -> str:
    digits = re.sub(r"\D", "", normalise_text(value))
    if value.strip().startswith("00"):
        digits = digits[2:]
    elif not value.strip().startswith("+") and digits.startswith("0"):
        digits = default_cc + digits.lstrip("0")
    elif not value.strip().startswith("+") and len(digits) <= 10 and default_cc and not digits.startswith(default_cc):
        digits = default_cc + digits
    if not 8 <= len(digits) <= 15:
        raise Invalid("phone number must have 8-15 digits including the country code")
    return digits


def is_yes(text: str) -> bool:
    return normalise_text(text).lower().strip(".! ") in YES


def is_no(text: str) -> bool:
    return normalise_text(text).lower().strip(".! ") in NO


def _number(text: str) -> float:
    m = re.search(r"-?\d+(?:[.,]\d+)*", text)
    if not m:
        raise Invalid("Please reply with a number.")
    raw = m.group(0)
    if raw.count(",") and raw.count("."):
        raw = raw.replace(",", "")
    elif raw.count(",") == 1 and len(raw.split(",")[1]) != 3:
        raw = raw.replace(",", ".")
    else:
        raw = raw.replace(",", "")
    return float(raw)


def parse_money(text: str) -> dict[str, Any]:
    t = normalise_text(text).lower()
    amount = _number(t)
    if re.search(r"\b(lpa|lakh|lakhs|lac|lacs|l)\b", t):
        amount *= 100_000
    elif re.search(r"\b(cr|crore|crores)\b", t):
        amount *= 10_000_000
    elif re.search(r"\d\s*(k|thousand|الف|ألف)\b", t):
        amount *= 1_000
    elif re.search(r"\b(m|mn|million|مليون)\b", t):
        amount *= 1_000_000
    if amount < 0 or amount > 1_000_000_000:
        raise Invalid("That amount does not look right. Please reply like: 180000 SAR")
    currency = None
    for token in re.findall(r"[a-z.]+|[₹$€£]|[؀-ۿ.]+", t):
        if token in CURRENCY_ALIASES:
            currency = CURRENCY_ALIASES[token]
            break
    if re.search(r"\b(lpa|lakh|lakhs|lac|lacs|crore)\b", t) and currency is None:
        currency = "INR"
    period = "monthly" if re.search(r"(per month|/month|monthly|pm\b|شهري)", t) else "annual"
    return {"amount": round(amount, 2), "currency": currency, "period": period}


def parse_days(text: str, q: dict) -> int:
    t = normalise_text(text).lower()
    if re.search(r"(immediate|immediately|now|serving|فورا|فوري|حالا)", t) and not re.search(r"\d", t):
        return 0
    words = {"one": 1, "two": 2, "three": 3, "four": 4, "six": 6, "a": 1, "an": 1}
    m = re.search(r"\b(one|two|three|four|six|a|an)\s+(day|week|month)", t)
    n = float(words[m.group(1)]) if m else _number(t)
    if re.search(r"(month|months|شهر|أشهر|اشهر|شهور)", t):
        days = n * 30
    elif re.search(r"(week|weeks|أسبوع|اسبوع|أسابيع)", t):
        days = n * 7
    else:
        days = n
    days = int(round(days))
    lo, hi = int(q.get("min", 0)), int(q.get("max", 365))
    if not lo <= days <= hi:
        raise Invalid(f"Please reply with a number of days between {lo} and {hi}.")
    return days


def parse_date(text: str, q: dict, today: date | None = None) -> str:
    t = normalise_text(text).replace(".", "-").replace("/", "-").replace(" ", "-")
    today = today or date.today()
    tl = t.lower()
    if tl in {"immediate", "immediately", "now", "today", "فورا", "اليوم"}:
        return today.isoformat()
    parsed = None
    for fmt in ("%d-%m-%Y", "%Y-%m-%d", "%d-%m-%y", "%d-%b-%Y", "%d-%B-%Y"):
        try:
            parsed = datetime.strptime(t, fmt).date()
            break
        except ValueError:
            continue
    if parsed is None:
        raise Invalid("Please send the date as DD-MM-YYYY, e.g. 15-01-2027.")
    if q.get("future_only", True) and parsed < today:
        raise Invalid("That date is in the past. Please send a future date (DD-MM-YYYY).")
    if parsed > today + timedelta(days=730):
        raise Invalid("That date is too far in the future. Please check it (DD-MM-YYYY).")
    return parsed.isoformat()


def parse_answer(q: dict, text: str) -> Any:
    """Return the normalised value for a text answer or raise Invalid with a friendly message."""
    kind = q.get("type", "text")
    t = normalise_text(text)
    if not t:
        raise Invalid("Please type your answer.")
    if kind == "text":
        if not 1 <= len(t) <= 300:
            raise Invalid("Please keep the answer under 300 characters.")
        return t
    if kind == "email":
        t = t.strip().strip("<>").lower()
        if not EMAIL_RE.match(t):
            raise Invalid("That does not look like an email address. Please check it, e.g. name@example.com")
        return t
    if kind == "number":
        value = _number(t)
        lo, hi = float(q.get("min", 0)), float(q.get("max", 1_000_000))
        if not lo <= value <= hi:
            raise Invalid(f"Please reply with a number between {lo:g} and {hi:g}.")
        return value
    if kind == "money":
        return parse_money(t)
    if kind == "days":
        return parse_days(t, q)
    if kind == "date":
        return parse_date(t, q)
    if kind == "yes_no":
        if is_yes(t):
            return True
        if is_no(t):
            return False
        raise Invalid("Please reply YES or NO.")
    if kind == "choice":
        choices = q.get("choices") or []
        if t.isdigit() and 1 <= int(t) <= len(choices):
            return choices[int(t) - 1]
        for c in choices:
            if c.lower() == t.lower():
                return c
        raise Invalid("Please reply with one of the numbers shown.")
    if kind == "document":
        raise Invalid("Please send the file as a document attachment (PDF or Word), or reply SKIP.")
    return t


def check_document(data: bytes, mime: str, max_bytes: int) -> str:
    """Validate an uploaded document by declared type and magic bytes. Returns the trusted mime type."""
    if len(data) == 0:
        raise Invalid("The file is empty. Please send it again.")
    if len(data) > max_bytes:
        raise Invalid(f"The file is too large (max {max_bytes // (1024 * 1024)} MB).")
    mime = (mime or "").split(";")[0].strip().lower()
    for allowed, magic in ALLOWED_DOC_MIME.items():
        if data.startswith(magic) and (mime == allowed or mime in ("", "application/octet-stream")):
            return allowed
    raise Invalid("Please send a PDF, Word (DOC/DOCX), JPG or PNG file.")


def display_value(q: dict, value: Any) -> str:
    kind = q.get("type")
    if kind == "money" and isinstance(value, dict):
        amt = f"{value['amount']:,.0f}"
        return f"{amt} {value.get('currency') or ''} ({value.get('period', 'annual')})".replace("  ", " ")
    if kind == "days":
        return f"{value} days"
    if kind == "yes_no":
        return "Yes" if value else "No"
    if kind == "date":
        try:
            return datetime.fromisoformat(value).strftime("%d-%m-%Y")
        except (TypeError, ValueError):
            return str(value)
    if kind == "document":
        return value.get("file_name", "received") if isinstance(value, dict) else "received"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)
