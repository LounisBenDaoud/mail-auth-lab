# Pinned by tag and by the multi-arch manifest digest: the build is
# reproducible, and `linux/amd64` and `linux/arm64` both still resolve.
FROM python:3.12.16-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        dnsutils \
        openssl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as a normal user, not root. The lab writes into the ./mail bind mount,
# so this uid must own it on the host: 1000 is the first user on Windows,
# macOS and most Linux desktops. Pass --build-arg MAIL_UID=$(id -u) if yours
# differs.
ARG MAIL_UID=1000
RUN useradd --uid "${MAIL_UID}" --create-home --shell /usr/sbin/nologin lab \
    && mkdir -p /mail/inbox /mail/quarantine /mail/rejected \
    && chown -R lab:lab /mail

USER lab

CMD ["python", "receiver.py"]
