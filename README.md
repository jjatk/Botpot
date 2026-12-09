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

TODO:

README.md, with:
Your group name and every member’s name and Pitt email
An architecture diagram of your deployed system, plus a short description of each component and how requests flow through it
Links to every repository that holds your project code and infrastructure as code (IaC)