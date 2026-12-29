# Atalaia

> *Atalaia: torre de vigia. Observe. Detecte. Encontre o sinal.*

**Monitor de superfície de ataque com trava de escopo, para bug bounty autorizado.**
Python puro (3.10+), zero dependências. Une recon de pentest com análise de dados:
descobre, pontua, guarda histórico e mostra o que mudou desde a última execução.

```mermaid
flowchart LR
  A[scope.json] --> B[Descoberta: CT logs + wordlist + import]
  B --> C{Trava de escopo}
  C --> D[DNS-over-HTTPS A/AAAA/MX/TXT/CAA/DMARC]
  D --> E[GET rate-limited, IP público fixado]
  E --> F[Checks + fingerprint + score]
  F --> G[(SQLite: histórico e diff)]
  G --> H[HTML + JSON + CSV + Markdown]
```

## Uso rápido

```bash
# offline, dados fictícios — não toca em ninguém
python -m atalaia examples/scope.json --demo --paths

# alvo real: só programa com escopo publicado que permita automação
python -m atalaia scope.local.json --i-am-authorized

# modo completo: descoberta + paths por tecnologia + fuzzing benigno
python -m atalaia scope.local.json --i-am-authorized \
  --subfinder --wordlist --paths --paths-file seclists.txt --fuzz \
  --targets-out targets.txt --nuclei \
  --json report.json --csv findings.csv --md report.md

# monitoramento contínuo com alerta (Discord/Slack)
ATALAIA_WEBHOOK=https://discord.com/api/webhooks/... \
python -m atalaia scope.local.json --i-am-authorized --watch-hours 6

python -m unittest discover -v
```

## O que ele encontra

- **Subdomain takeover** (25+ fingerprints: GitHub Pages, Heroku, S3, Azure, Shopify,
  Fastly, Netlify, Vercel…) e CNAME pendurado (NXDOMAIN)
- **Caminhos sensíveis** (opt-in `--paths`, GET único, marcador obrigatório):
  `.git/HEAD`, `.env`, `.svn/entries`, `server-status`, actuator, Swagger
- **CORS** perigoso (null/wildcard com credenciais), **cookies** sem
  Secure/HttpOnly/SameSite, headers de segurança ausentes, clickjacking
- **TLS** expirando/expirado, certificado inválido, vazamento de versão,
  listagem de diretório, stack trace exposto
- **Postura de e-mail/DNS**: SPF ausente/fraco, DMARC ausente ou só monitorando, sem CAA
- **Fingerprint profundo** com versão quando divulgada (`nginx 1.24.0`,
  `jQuery 3.7.1`, WordPress, Next.js…) e título da página
- **Takeover com confiança**: CNAME + marcador de recurso não reivindicado
  (+ HTTP 404) = `confidence=critical`; CNAME de serviço + 404 = candidato

Tudo é **lead**, não bug provado: verifique manualmente antes de reportar.

## Fuzzing inteligente (opt-in `--fuzz`)

Extrai parâmetros reais dos links/formulários da homepage e testa sondas
benignas, com teto de 30 por host e o mesmo rate limit global:

- **Reflexão XSS**: canário único; alerta se voltar sem escape
- **LFI**: marcador `root:...:0:0:` em parâmetros de arquivo
- **SQLi**: aspa simples + erro de SQL divulgado
- **Open redirect**: parâmetro de retorno apontando para fora
- **SSRF**: só para `--callback` **seu** (nunca endereço interno/metadata)

Caminhos (`--paths`) ganham **detecção de soft-404** por hash/tamanho contra
uma baseline, **priorização por tecnologia** (WordPress testa `wp-json`
primeiro) e **wordlist externa** (`--paths-file`, estilo SecLists/Assetnote,
sanitizada e com teto).

## Pipeline com outras ferramentas

```text
subfinder (--subfinder) -> Atalaia (escopo/fingerprint/score)
  -> targets.txt (--targets-out, entrada p/ httpx) -> nuclei (--nuclei)
  -> achados importados (--nuclei-results arquivo.jsonl)
```

Tudo que entra (subfinder, nuclei) é filtrado pela trava de escopo antes de
virar achado. Monitoramento contínuo com `--watch-hours 6` e webhook
Discord/Slack só quando surge host/achado novo.

## Análise de dados

- **Score de prioridade (0–100)** por matriz de risco: `.env` 100, LFI 95,
  takeover 90, `.git` 80… + bônus para Jenkins/Grafana/Kibana e nomes
  interessantes (`admin`, `api`, `staging`, `vpn`…)
- **Histórico em SQLite** com diff entre execuções: hosts novos, achados novos
  e achados resolvidos
- **Exportações** HTML (dashboard dark), JSON, CSV e Markdown pronto para colar
  nas notas do programa
- **Paralelismo com educação**: workers configuráveis, mas um único rate limit
  global e thread-safe vale para todos

## Descoberta

1. **Certificate Transparency** (crt.sh) — passivo
2. **`--wordlist`** (opt-in) — ~45 prefixos comuns via DNS, rate-limited
3. **`--hosts arquivo`** — importa saída de subfinder/amass/etc.

Toda fonte passa pela mesma trava de escopo antes de qualquer requisição.

## Segurança do desenho

| Risco | Controle |
|---|---|
| Testar fora do escopo | Allow-list, exclusões vencem, padrões amplos rejeitados |
| DNS rebinding / host interno | Só IP público (v4/v6), conexão fixada no IP validado |
| Redirect para fora do escopo | Redirect nunca é seguido |
| Derrubar o alvo | Rate limit global (máx. 10 req/s), 1 GET por host (+ caminhos opt-in) |
| Vazar segredo | Valor de cookie nunca é gravado |
| XSS no relatório | Todo dado externo é escapado |
| Rodar sem querer | Scan real exige `--i-am-authorized` |

## Limitações

Somente HTTPS/443; hosts com TLS inválido são sinalizados e lidos sem verificação
de certificado; fingerprints de takeover podem ficar desatualizados; descoberta
por CT logs não vê subdomínios sem certificado público.

## Ética

Use apenas em ativos que você tem autorização para testar e siga as regras de
cada programa (alguns proíbem automação). Licença MIT.
