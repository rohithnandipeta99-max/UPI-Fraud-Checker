FROM python:3.12-slim

# Install Tesseract OCR (needed for Linux cloud hosting) + libgomp for NumPy
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies + pytesseract for Linux OCR
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt pytesseract

# Copy project files
COPY . .

# Ensure SQLite data directory exists
RUN mkdir -p /app/data

# Render / Railway / Fly inject PORT automatically
ENV PORT=8000
EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT}"]
