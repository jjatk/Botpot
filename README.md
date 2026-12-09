# Botpot

Fake SSH and Telnet servers (Cowrie honeypots) on AWS that record what real internet attackers do once they think they have broken in. Every attack session is rebuilt into DynamoDB, tagged with the attacker's country and city, and summarized in plain English by xAI's Grok. A small dashboard shows live sessions, full transcripts and the top passwords, usernames and commands.

## Group

**Group name:** Botpot

| Member | Pitt email | GitHub |
| --- | --- | --- |
| Justin Atkins | <jja78@pitt.edu> | [jjatk](https://github.com/jjatk) |
| Jack Zheng | <jaz137@pitt.edu> | [jazhg](https://github.com/jazhg) |

## Repositories

All project code and infrastructure as code are in one repository:

| What | Where |
| --- | --- |
| Everything (application code + IaC) | <https://github.com/jjatk/Botpot> |
| Terraform (IaC) | [infrastructure/](https://github.com/jjatk/Botpot/tree/main/infrastructure) |
| Lambda functions | [lambdas/](https://github.com/jjatk/Botpot/tree/main/lambdas) |
| Sensor bootstrap + log-shipping agent | [sensor/](https://github.com/jjatk/Botpot/tree/main/sensor) |
| Dashboard | [web/](https://github.com/jjatk/Botpot/tree/main/web) |
| Data: every session the sensors recorded, with transcripts and AI summaries | [data/](https://github.com/jjatk/Botpot/tree/main/data) |

## Architecture

```mermaid
flowchart TD
    Sensor[Cowrie sensor on EC2] -->|SSH and Telnet logs| S3[S3]
    S3 --> Ingest[Ingest Lambda] --> DB[(DynamoDB)]
    Ingest --> Summary[Summarizer Lambda + Grok] -->|Summary| DB
    UI[Dashboard] -->|Sign in| Auth[Cognito]
    UI -->|Request with token| API[API Gateway + API Lambda] -->|Read sessions| DB
```

## Component Descriptions

1. Activity Capture: Cowrie is used to record activity on its fake SSH & Telnet servers.
2. Recordings: A log agent then sends the recording to S3.
3. Processing: Each upload triggers the ingest Lambda, which groups events into sessions in DynamoDB. For select sessions, a second Lambda asks Groq for a summary and saves it.
4. Dashboard: A dashboard user signs in with Cognito. API Gateway checks the user's token, then the API Lambda reads DynamoDB and returns the results to the dashboard.