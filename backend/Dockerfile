# Use a lightweight official Python image
FROM python:3.11-slim

# Prevent Python from writing .pyc files and force stdout to flush immediately
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Set the working directory inside the container
WORKDIR /app

# Install system dependencies required for scanners (like git for Semgrep)
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy the requirements file and install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the backend code into the container
COPY . .

# Expose the port Uvicorn runs on
EXPOSE 2714

# Boot the FastAPI server
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "2714"]