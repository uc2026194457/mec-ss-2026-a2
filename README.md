# MEC SS 2026/2027 – Assignment #2: Secure Coding and Vulnerability Detection

> 🚧 README provisório – a completar ao longo do trabalho.

## Autor

| Nome | Nº de aluno | Email |
|------|-------------|-------|
| Nuno | 2026194457 | uc2026194457@student.uc.pt |

Trabalho individual.

## Enunciado

[`2026_SS-MEC_A2_v1.0.pdf`](2026_SS-MEC_A2_v1.0.pdf)

## Stack

- Python (Flask) – [`python/`](python)
- PostgreSQL – [`postgresql/`](postgresql)
- Docker Compose – [`docker-compose-python-psql.yml`](docker-compose-python-psql.yml) (do repositório inicial)

## Como correr

```sh
./docker-compose-python-psql.sh
```

ou, sem parar outros contentores Docker:

```sh
docker compose -f docker-compose-python-psql.yml up --build
```

A aplicação fica em http://localhost:8080.

## Exercício 1 – Funcionalidades

- [ ] Part 1.1 – Login (vulnerável / correto)
- [ ] Part 1.2 – Mensagens (vulnerável / correto)
- [ ] Part 1.3 – Pesquisa de livros (vulnerável / correto)

## Exercício 2 – Deteção de vulnerabilidades

- [ ] Ferramenta de testes (ex.: ZAP)
- [ ] Ferramenta de análise estática no GitHub Actions (ex.: Semgrep)
- [ ] Exploit + tabela de TPs / FPs / FNs

## Referências

O README original do repositório inicial está em [`README-starter.md`](README-starter.md).
