FROM python:3.12-slim
WORKDIR /apps
COPY app/requirements.txt /apps/requirements.txt
RUN pip install --no-cache-dir -r /apps/requirements.txt
COPY app/ /apps/
RUN useradd -m app && chown -R app /apps
USER app
EXPOSE 5050
CMD ["python", "app.py"]
