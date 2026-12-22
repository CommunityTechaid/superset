FROM apache/superset:6.1.0
USER root
# The base image is "lean": database drivers and the OAuth client are ours to add.
# It manages Python packages with uv in /app/.venv (plain pip would install outside it).
RUN uv pip install --no-cache psycopg2-binary Authlib
COPY superset_config.py /app/pythonpath/
# Lets anyone who can access all queries see every saved query, not just their own.
# This replaces an upstream file, so re-diff it whenever the base image changes.
COPY filters.py /app/superset/queries/saved_queries/
# The words on the login button.
COPY head_custom_extra.html /app/superset/templates/
USER superset
