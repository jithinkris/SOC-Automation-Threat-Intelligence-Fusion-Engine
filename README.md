# SOC Engine

SOC Engine is a Python-based security operations center prototype for alert management, incident tracking, threat intelligence, and vulnerability scanning.

## Project structure

- `app.py` — Flask application entry point
- `run.py` — Local development server launcher
- `config.py` — Application configuration
- `requirements.txt` — Python dependencies
- `api/` — API endpoint modules
- `models/` — Domain models for alerts, incidents, scan results, threat intelligence, and users
- `routes/` — Web routes for authentication and page views
- `services/` — Core services for correlation, NLP classification, reporting, scheduling, scoring, threat intel, and scanning
- `static/` — CSS and static assets
- `templates/` — Jinja2 HTML templates

## Setup

1. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Run the application:
   ```bash
   python run.py
   ```

4. Open the app in your browser at `http://127.0.0.1:5000`.

## Notes

- Add any sensitive or environment-specific files to `.gitignore` to keep them out of version control.
- If the app uses a local database file such as `soc_engine.db`, it is already ignored.
- Update this README with project-specific usage details, deployment steps, and architecture notes as needed.
