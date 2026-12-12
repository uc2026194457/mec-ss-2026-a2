# MEC SS 2026/2027 – Assignment #2: Secure Coding and Vulnerability Detection

[![Static Analysis (DevSecOps)](https://github.com/uc2026194457/mec-ss-2026-a2/actions/workflows/static-analysis.yml/badge.svg)](https://github.com/uc2026194457/mec-ss-2026-a2/actions/workflows/static-analysis.yml)

Implementação de três funcionalidades web em versão **vulnerável** e **correta**, e deteção das vulnerabilidades com análise estática (em CI) e teste dinâmico.

## Autor

| Nome | Nº de aluno | Email |
|------|-------------|-------|
| Nuno | 2026194457 | uc2026194457@student.uc.pt |

Trabalho individual.

## Stack

- Python (Flask) – [`python/`](python)
- PostgreSQL – [`postgresql/`](postgresql)
- Docker Compose – [`docker-compose-python-psql.yml`](docker-compose-python-psql.yml)

## Como correr

```sh
./docker-compose-python-psql.sh
```

Requer Docker com `docker compose` (v2). A aplicação fica em http://localhost:8080.

Credenciais de teste: **admin** / **Assignment2**.

## Exercício 1 – Funcionalidades

- [x] Part 1.1 – Login (vulnerável / correto)
- [x] Part 1.2 – Mensagens (vulnerável / correto)
- [x] Part 1.3 – Pesquisa de livros (vulnerável / correto)

Vulnerabilidades e boas práticas de cada versão estão descritas no [relatório](docs/relatorio.md#2-exercício-1--funcionalidades-e-segurança).

## Exercício 2 – Deteção de vulnerabilidades

- [x] **Análise estática no GitHub Actions** – Semgrep + Bandit ([`.github/workflows/static-analysis.yml`](.github/workflows/static-analysis.yml))
- [x] **Teste dinâmico** – OWASP ZAP (scan autenticado)
- [x] **Tabela de TPs / FPs / FNs** e discussão no [relatório](docs/relatorio.md#35-classificação-tp--fp--fn-e-discussão)
- [x] **Guias de exploração** nas páginas vulneráveis (SQLi/XSS, várias formas) + payloads no [relatório](docs/relatorio.md#36-exploração-das-partes-vulneráveis-guias)

Ferramentas: **2 SAST** (Semgrep, Bandit) + **1 DAST** (ZAP).

## Challenge – Autenticação em dois fatores (2FA / TOTP)

- [x] 2.º fator **TOTP** no login correto (`pyotp`), compatível com Google Authenticator / Authy
- [x] **Página de registo** (`/register`, link na página inicial) — cria conta (password com hash+salt) e gera **QR code** TOTP para o autenticador

Após a password, o login correto exige um código de 6 dígitos em `/part1_2fa` antes de iniciar a sessão. Em **`/register`** qualquer utilizador (ou o docente) pode criar a sua conta e obter o QR code para a app autenticadora, entrando depois pelo login correto. Detalhes, boas práticas e enrolamento no [relatório](docs/relatorio.md#4-challenge--autenticação-em-dois-fatores-2fa--totp).

## Documentação

- 📄 **Relatório:** [`docs/relatorio.md`](docs/relatorio.md)
- 📁 **Evidências:** [`docs/evidencias/`](docs/evidencias) — resultados e screenshots do GitHub Actions (Semgrep/Bandit), relatórios do ZAP, evidências dos exploits e teste do 2FA.

## Referências

README original do repositório inicial: [`README-starter.md`](README-starter.md). Enunciado: [`2026_SS-MEC_A2_v1.0.pdf`](2026_SS-MEC_A2_v1.0.pdf).
