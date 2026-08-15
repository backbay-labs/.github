FROM python:3.13.11-slim-bookworm@sha256:20080e807bfc404f8450b185cf0fc95d553462673598549613735f70a5b4d5d0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY Dockerfile railway.json .dockerignore /app/
COPY ambush-assurance/check.py ambush-assurance/generation.py ambush-assurance/github-app-manifest.json ambush-assurance/policy.toml ambush-assurance/service.py ambush-assurance/transitions.toml /app/ambush-assurance/
COPY ambush-assurance/canonical/ci.yml /app/ambush-assurance/canonical/ci.yml
COPY ambush-assurance/rulesets/render_app_ruleset.py ambush-assurance/rulesets/render_branch_protection.py ambush-assurance/rulesets/verify_railway_effective_config.py /app/ambush-assurance/rulesets/
RUN python3 -B -c "import sys; sys.path.insert(0, '/app/ambush-assurance'); from generation import generation_digest; generation_digest()"

USER 65534:65534
EXPOSE 8080

CMD ["python3", "-B", "/app/ambush-assurance/service.py"]
