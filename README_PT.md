<div align="center">

**🌐 Selecione o Idioma / Choose Language / Elija el Idioma**

[![🇧🇷 Português](https://img.shields.io/badge/🇧🇷%20Português-Atual-009C3B?style=for-the-badge)](README_PT.md)&nbsp;&nbsp;&nbsp;[![🇺🇸 English](https://img.shields.io/badge/🇺🇸%20English-README.md-005CA5?style=for-the-badge)](README.md)&nbsp;&nbsp;&nbsp;[![🇪🇸 Español](https://img.shields.io/badge/🇪🇸%20Español-README__ES.md-C60B1E?style=for-the-badge)](README_ES.md)

</div>

---

<div align="center">

```
███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║██║     ██║
╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚═╝     ╚═╝
               SENTINEL SOC PLATFORM
       Operações defensivas locais e resposta a casos
```

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-3.24%2B-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Biblioteca padrão](https://img.shields.io/badge/Runtime-Biblioteca%20padrão-444444?style=for-the-badge)
![Testes](https://img.shields.io/badge/Testes-unittest-2E7D32?style=for-the-badge)
![Interface](https://img.shields.io/badge/UI-JavaScript%20puro-F7DF1E?style=for-the-badge&logo=javascript&logoColor=111111)
![Persistência](https://img.shields.io/badge/Persistência-SQLite-1565C0?style=for-the-badge)

<br/>

> **Um espaço local de operações de segurança para monitoramento defensivo sintético.**
> Ingira eventos limitados, faça a triagem de alertas correlacionados e preserve evidências.

<br/>

![Arquivos próprios](https://img.shields.io/badge/Código%20e%20testes%20próprios-62-005CA5?style=flat-square)
![Linhas efetivas](https://img.shields.io/badge/Linhas%20efetivas-verificadas%2010.567-009C3B?style=flat-square)
![Testes automatizados](https://img.shields.io/badge/Testes%20automatizados-306-2E7D32?style=flat-square)
![Dependências de runtime](https://img.shields.io/badge/Dependências%20externas%20de%20runtime-0-00897B?style=flat-square)

</div>

---

## 📑 Índice

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

<table>
<tr><th>🏗️ Sistema</th><th>💼 Negócio</th></tr>
<tr><td><a href="#-visão-geral">🌟 Visão Geral</a></td><td><a href="#-regras-de-negócio">💼 Regras de Negócio</a></td></tr>
<tr><td><a href="#️-arquitetura-do-sistema">🏗️ Arquitetura do Sistema</a></td><td><a href="#-requisitos-funcionais">✅ Requisitos Funcionais</a></td></tr>
<tr><td><a href="#️-stack-tecnológica">🛠️ Stack Tecnológica</a></td><td><a href="#-requisitos-não-funcionais">⚡ Requisitos Não Funcionais</a></td></tr>
<tr><td><a href="#-padrões-de-projeto-aplicados">🎨 Padrões de Projeto Aplicados</a></td><td><a href="#-modelo-de-dados">🗄️ Modelo de Dados</a></td></tr>
<tr><td><a href="#-estrutura-do-projeto">📁 Estrutura do Projeto</a></td><td><a href="#-fluxos-do-sistema">🔄 Fluxos do Sistema</a></td></tr>
<tr><td><a href="#-módulos-do-sistema">📦 Módulos do Sistema</a></td><td><a href="#-segurança">🔐 Segurança</a></td></tr>
<tr><th>📐 Design</th><th>🔐 Segurança &amp; Operações</th></tr>
<tr><td><a href="#-instalação--execução">🚀 Instalação &amp; Execução</a></td><td><a href="#-testes-automatizados">🧪 Testes Automatizados</a></td></tr>
<tr><td><a href="#-métricas--monitoramento">📊 Métricas &amp; Monitoramento</a></td><td><a href="#️-limitações-conhecidas">⚠️ Limitações Conhecidas</a></td></tr>
</table>

---

</details>

## 🌟 Visão Geral

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

Sentinel SOC é uma aplicação local de monitoramento e resposta defensiva. Analistas podem ingerir eventos sintéticos ou fornecidos por eles via JSON, JSON Lines, syslog RFC3164/RFC5424, CEF/LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry e Windows Event XML, GCP Audit Logs, Azure Activity Logs e OCSF. O pipeline normaliza, enriquece e redige dados antes de persistir e avaliar regras temporais.

Alertas podem passar por triagem, receber a classificação de falso positivo ou ser vinculados a um caso de investigação. Casos permitem atribuição dentro da organização, comentários, linha do tempo cronológica de evidências e anexos de texto pequenos, validados, redigidos, resumidos por hash e armazenados no banco. Playbooks defensivos registram apenas etapas simuladas. Eles nunca enviam comandos a um host nem chamam um serviço externo de resposta.

A API WSGI e a interface web usam a mesma camada de serviços. SQLite guarda clientes, identidades, sessões, eventos, regras, alertas, casos, indicadores, execuções de playbook e trilha de auditoria. O runtime usa a biblioteca padrão do Python; a interface usa HTML semântico, CSS e JavaScript puro.

### 🎯 Objetivos do Sistema

| Objetivo | Descrição |
|---|---|
| 🛡️ Escopo defensivo | Observar eventos e coordenar análises sem recursos de ataque ou exploração. |
| 📥 Ingestão controlada | Receber feeds JSON, JSON Lines, syslog RFC3164/RFC5424, CEF/LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry e Windows Event XML, GCP Audit Logs, Azure Activity Logs e OCSF por conectores do cliente. |
| 🧭 Detecção rastreável | Preservar versões de regras, vínculos de alertas, horários e eventos de evidência. |
| 🗂️ Continuidade de casos | Guardar responsáveis, comentários, anexos, execuções simuladas e mudanças de estado. |
| 🧱 Separação de clientes | Incluir o cliente autenticado em cada consulta e alteração de dados. |
| 🔎 Resultados revisáveis | Exibir severidade, idade da fila, saúde das fontes, carga de casos e falsos positivos. |
| 🧪 Demonstração segura | Reproduzir eventos sintéticos de faixas reservadas e um cenário benigno de ruído. |
| 📴 Operação local | Executar com SQLite incorporado e sem serviço externo de runtime. |

---

</details>

## 🏗️ Arquitetura do Sistema

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

### Diagrama de Módulos

```mermaid
flowchart TB
  subgraph UI["Interface de analista"]
    Browser["Interface web\nstatic/app.js + styles.css"]
  end
  subgraph HTTP["Fronteira HTTP"]
    WSGI["Roteador WSGI\nserver.py"]
    Auth["Sessão, CSRF, RBAC\nidentity.py"]
  end
  subgraph Domain["Serviços defensivos"]
    Connector["Registro de conectores\nconnectors.py"]
    Ingest["Normalizar, deduplicar, enriquecer\ningestion.py + parsers.py"]
    Rule["Regras temporais versionadas\nrules.py"]
    Case["Alertas, casos, evidências\ncases.py"]
    Intel["Indicadores do cliente\nintel.py"]
    Playbook["Resposta simulada\nplaybooks.py"]
  end
  subgraph Data["Persistência local"]
    SQLite[("SQLite\nstorage.py")]
    Audit["Auditoria de ações\naudit.py + audit_chain.py"]
  end
  Browser --> WSGI
  WSGI --> Auth
  WSGI --> Connector
  Connector --> Ingest
  Ingest --> Intel
  Ingest --> Rule
  Rule --> Case
  WSGI --> Case
  WSGI --> Playbook
  Auth --> SQLite
  Ingest --> SQLite
  Case --> SQLite
  Intel --> SQLite
  Playbook --> SQLite
  Auth --> Audit
  Case --> Audit
  style UI fill:#1e3a5f,color:#fff
  style HTTP fill:#1a3a1a,color:#fff
  style Domain fill:#3a2a1a,color:#fff
  style Data fill:#2a1a3a,color:#fff
```

### Camadas da Arquitetura

```mermaid
flowchart LR
  A["Navegador e cliente REST"] --> B["WSGI e identidade"]
  B --> C["Serviços da aplicação"]
  C --> D["SQLite e auditoria"]
  style A fill:#1565C0,color:#fff
  style B fill:#2E7D32,color:#fff
  style C fill:#6A1B9A,color:#fff
  style D fill:#BF360C,color:#fff
```

Cada operação de escrita abre uma transação SQLite. Eventos e alertas são confirmados juntos. Alterações de caso, linha do tempo, metadados de anexos, resultado de playbook e auditoria são limitados ao cliente no serviço. Registros de auditoria usam uma cadeia SHA-256 por cliente, verificada no diagnóstico e em `GET /api/audit`. A interface renderiza texto de eventos com nós de texto do DOM.

---

</details>

## 🛠️ Stack Tecnológica

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

<table>
<tr><th>Camada</th><th>Tecnologia</th><th>Versão</th><th>Finalidade</th></tr>
<tr><td rowspan="3">Runtime</td><td>Python</td><td>3.11+</td><td>Serviços, parser, autenticação, CLI e API WSGI</td></tr>
<tr><td>Biblioteca padrão Python</td><td>Incluída</td><td>HTTP, JSON, CSV, hash, derivação de senhas e testes</td></tr>
<tr><td>SQLite</td><td>3.24+</td><td>Estado operacional persistente por cliente</td></tr>
<tr><td rowspan="3">Interface</td><td>HTML</td><td>HTML5</td><td>Estrutura acessível do espaço de trabalho</td></tr>
<tr><td>CSS</td><td>CSS3</td><td>Layout responsivo, contraste e redução de movimento</td></tr>
<tr><td>JavaScript</td><td>Compatível com ES2021</td><td>Painel e ações de caso ligados à sessão</td></tr>
<tr><td rowspan="2">Qualidade</td><td>unittest</td><td>Biblioteca padrão Python</td><td>Testes de API, segurança, persistência e fluxos</td></tr>
<tr><td>audit_scale.py</td><td>Próprio</td><td>Inventário reproduzível de arquivos e linhas efetivas</td></tr>
</table>

O runtime não exige pacotes externos. A compilação opcional de wheel usa o backend setuptools declarado em `pyproject.toml`.

---

</details>

## 🎨 Padrões de Projeto Aplicados

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

| Padrão | Onde | Motivo |
|---|---|---|
| Fronteira de serviço | `service.py` | Oferece à API uma entrada de orquestração para simulação, ingestão e consultas do painel. |
| Registro de adaptadores | `connectors.py` | Registra conectores JSON, JSONL, syslog RFC3164/RFC5424, CEF/LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry e Windows Event XML, GCP Audit Logs, Azure Activity Logs e OCSF. |
| Valor de evento normalizado | `parsers.py` | Transporta evento canônico validado e impressão digital estável. |
| Fronteira de repositório | `storage.py` | Centraliza schema, pragmas, transações e verificações de integridade. |
| Autorização por política | `identity.py` | Aplica os papéis antes de alterações de caso, fonte, playbook ou regra. |
| Despacho de estratégias | `rules.py` | Mapeia o nome do matcher para estratégias defensivas suportadas. |
| Auditoria encadeada | `audit.py`, `audit_chain.py` | Registra ações redigidas, encadeia linhas por cliente com SHA-256 e verifica o histórico. |
| Máquina de estados explícita | `cases.py` | Restringe transições ao ciclo de investigação suportado. |
| Adaptador de simulação | `playbooks.py` | Persiste planos de resposta sem efeitos externos. |
| Renderização segura | `static/app.js` | Cria nós de texto em vez de inserir texto de eventos como HTML. |

---

</details>

## 📁 Estrutura do Projeto

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

```text
sentinel-soc-platform/                         # raiz do projeto
├── sentinel_soc/                               # pacote próprio da aplicação
│   ├── audit.py, audit_chain.py                # histórico encadeado de ações por cliente
│   ├── cases.py, reporting.py, report_verifier.py # casos, exportacoes sanitizadas e verificacao offline do checksum
│   ├── apache.py, azure_activity.py, cef.py, cloudtrail.py, gcp_audit.py # parsers de endpoint e cloud
│   ├── kubernetes_audit.py, leef.py, ocsf.py, opentelemetry.py, suricata_eve.py # parsers de eventos
│   ├── rfc5424.py, stix.py, windows_event.py, zeek.py # syslog, inteligencia e rede
│   ├── cli.py                                  # comandos serve, check, demo, config e verify-report
│   ├── config.py                               # configurações validadas
│   ├── connectors.py                           # registro y adaptadores por cliente
│   ├── dashboard.py                            # métricas operacionais, SLA e fontes
│   ├── identity.py                             # senhas, sessões, papéis e usuários
│   ├── ingestion.py                            # admissão, deduplicação e detecção
│   ├── intel.py                                # importa JSON, CSV y STIX; enriquece eventos
│   ├── parsers.py                              # despacho acotado y normalizacion de formatos
│   ├── playbooks.py                            # planos defensivos simulados
│   ├── rules.py                                # regras temporais versionadas
│   ├── sanitize.py                             # redação de segredos e evidência CSV segura
│   ├── server.py                               # API WSGI, sessão, CSRF e interface
│   ├── service.py                              # casos de uso e simulação de eventos
│   ├── storage.py                              # schema SQLite, transações e integridade
│   ├── util.py                                 # limites, timestamps e valores compartilhados
│   ├── validation.py                           # validação estrita e limitada
│   ├── static/                                 # arquivos da interface
│   │   ├── app.js                              # interações de analista
│   │   └── styles.css                          # estilos responsivos
│   └── synthetic_events.jsonl                 # 14 eventos sintéticos e de ruído
├── tests/                                      # suítes unittest
├── tools/                                      # utilitários próprios
│   └── audit_scale.py                          # inventário e relatório dos limites
├── data/                                       # estado local SQLite persistente
├── pyproject.toml                              # metadados e ponto de entrada
├── README.md                                   # guia em inglês
├── README_PT.md                                # guia em português brasileiro
└── README_ES.md                                # guia em espanhol
```

O banco é criado no primeiro início e fica fora das contagens de arquivos de código. Até a entrada de dados locais pelo operador, ele contém apenas usuários sintéticos.

---

</details>

## 📦 Módulos do Sistema

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

### API HTTP e interface de analista

`server.py` serve a interface, os arquivos estáticos e a API JSON. Verifica Host, sessão, CSRF, limite do corpo e papel antes de uma alteração.

| Responsabilidade | Interface | Limite |
|---|---|---|
| Sessão | `GET /api/session`, `POST /api/login`, `POST /api/logout` | Cookie HttpOnly e SameSite Strict |
| Operações | `GET /api/dashboard`, `GET /api/metrics` | Apenas o cliente atual |
| Interface | `/`, `/assets/app.js`, `/assets/styles.css` | Arquivos locais e CSP restritiva |

---

### Identidade e autorização

`identity.py` guarda hashes PBKDF2, sessões opacas aleatórias, tokens CSRF e quatro papéis. `config.py` impede bind fora de loopback sem autorização explícita e cookies seguros.

| Papel | Leitura | Ações de analista | Resposta | Administração |
|---|---:|---:|---:|---:|
| `viewer` | ✅ | ⬜ | ⬜ | ⬜ |
| `analyst` | ✅ | ✅ | ⬜ | ⬜ |
| `responder` | ✅ | ✅ | ✅ | ⬜ |
| `tenant_admin` | ✅ | ✅ | ✅ | ✅ |

---

### Conectores e ingestão

`connectors.py` registra feeds limitados JSON, JSONL, syslog, Apache, CEF, LEEF, CloudTrail, GCP Audit, Azure Activity, Kubernetes audit, OCSF, Suricata EVE, Windows Event XML, Zeek e OpenTelemetry. A ingestao valida o cliente e limites de lote e taxa.

| Rota | Entrada | Resultado |
|---|---|---|
| `POST /api/events` | Vetor de eventos normalizados | Lote verificado por cliente |
| `POST /api/connectors/{id}/ingest` | JSON, syslog, CEF ou LEEF | Lote vinculado à fonte |
| `POST /api/connectors/{id}/ingest-jsonl` | JSON, syslog, CEF ou LEEF | Lote analisado e vinculado à fonte |

---

### Parser e normalização

`parsers.py` valida evento, severidade, ator, IP e atributos limitados; redige os dados antes de persistir. `rfc5424.py` valida cabecalho e dados estruturados. Parsers Apache, Azure Activity, CEF, CloudTrail, GCP Audit, Kubernetes, LEEF, OCSF, OpenTelemetry, Suricata, Windows Event XML e Zeek aplicam limites. `stix.py` converte indicadores STIX 2.1 exatos.

| Campo | Normalização |
|---|---|
| Horário | Fuso obrigatório, serializado em UTC |
| IPs | Validados com `ipaddress` do Python |
| Tipo de evento | Nome limitado em minúsculas |
| Valores sensíveis | Chaves secretas e credenciais comuns redigidas |

---

### Detecção e correlação

`rules.py` armazena versões imutáveis e avalia estratégias suportadas. A correlação usa cliente, ator, tipo, horário e janela configurada. Alertas repetidos são agrupados por regra e janela.

| Regra | Correspondência |
|---|---|
| `auth-failure-burst` | Cinco falhas de autenticação em dez minutos |
| `success-after-failures` | Sucesso após falhas repetidas |
| `privilege-change` | Registro de concessão de papel privilegiado |
| `threat-indicator-match` | Endereço, hash ou domínio corresponde à inteligência do cliente |
| `rapid-country-change` | Sucessos de autenticação em países diferentes dentro de uma hora |

---

### Inteligência de ameaças

`intel.py` importa indicadores JSON e CSV de IPv4, IPv6, SHA-256 e domínios ASCII. Importação e correspondência são limitadas à organização autenticada.

| Indicador | Validação |
|---|---|
| IPv4 / IPv6 | Endereço canônico compatível com a versão declarada |
| SHA-256 | Exatamente 64 caracteres hexadecimais |
| Domínio | Nome DNS ASCII limitado, sem esquema de URL |
| Confiança | Inteiro de 0 a 100 |

---

### Alertas, casos e evidências

`cases.py` implementa triagem, falsos positivos, ciclo de casos, atribuição no mesmo cliente, comentários redigidos, anexos de texto e evidências na linha do tempo. `reporting.py` exporta um retrato JSON limitado por cliente, com dados redigidos, metadados de anexos sem bytes, estado de truncamento e checksum SHA-256 reproduzível; o checksum não é assinatura digital; `sentinel-soc verify-report` confere arquivos baixados offline. Nomes de anexo viram nomes-base, e conteúdo JSON e CSV é sanitizado antes do hash.

| Recurso de caso | Registro persistido |
|---|---|
| Mudança de estado | Estado do caso e evento de linha do tempo |
| Atribuição | Usuário ativo no cliente atual |
| Comentário | Texto redigido e autor |
| Anexo | Bytes sanitizados, tipo, tamanho e SHA-256 |
| Evidência da detecção | ID do evento vinculado e entrada cronológica |

---

### Playbooks defensivos

`playbooks.py` oferece listas para revisão de conta, endpoint e phishing. Cada etapa é marcada como simulada, armazenada e adicionada à linha do tempo do caso.

| Playbook | Exemplo de revisão |
|---|---|
| `account-review` | Preservar evidências de identidade e solicitar contenção aprovada por pessoa |
| `endpoint-review` | Preservar identificadores e pedir avaliação da equipe de endpoint |
| `phishing-review` | Preservar o relato e comparar indicadores sem abrir URLs |

---

### Persistência, auditoria e operação

`storage.py` gerencia o schema SQLite e as transações. `audit.py` registra cliente, ator, alvo, ação, solicitação e detalhes redigidos. `audit_chain.py` encadeia cada linha, verifica a cadeia do cliente e alimenta o painel de integridade para analistas. `dashboard.py` calcula fila, conectores, SLA, carga e falsos positivos.

| Módulo | Dados operacionais |
|---|---|
| `storage.py` | Integridade do schema, chaves estrangeiras e contagens por cliente |
| `audit.py`, `audit_chain.py` | Consultas paginadas, exportação JSONL, migração, cadeia SHA-256 e verificação |
| `dashboard.py` | Idade do alerta, metas de resposta, fontes e contagens da fila |
| `cli.py` | Início, prontidão do banco e exibição de limites locais |

---

</details>

## 💼 Regras de Negócio

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

### Identidade e admissão de eventos

| # | Regra | Aplicação |
|---|---|---|
| RN-01 | Cada conta pertence a um cliente. | Chaves estrangeiras e consultas filtradas |
| RN-02 | O usuário só acessa o cliente usado no login. | Identidade da sessão e contexto de serviço |
| RN-03 | Analista ou superior pode triar e ingerir eventos. | Verificação de papel antes da alteração |
| RN-04 | Somente administradores gerenciam conectores, feeds e versões de regras. | Política do papel administrador |
| RN-05 | Eventos precisam de fonte habilitada do cliente autenticado. | Consulta do conector e análise vinculada à fonte |
| RN-06 | Impressões digitais repetidas do mesmo cliente entram uma só vez. | Restrição única cliente/impressão digital |

### Detecção e resposta

| # | Regra | Aplicação |
|---|---|---|
| RN-07 | Atualizações de regra criam uma nova versão. | Chave composta cliente/regra/versão |
| RN-08 | Atribuição exige usuário ativo do mesmo cliente. | Consulta filtrada e chave estrangeira composta |
| RN-09 | Apenas responders resolvem e encerram casos e alertas. | Verificação de papel na transição |
| RN-10 | Casos encerrados não podem ser reabertos. | Máquina de estados explícita |
| RN-11 | Playbooks não executam ações externas. | Resultado restrito ao modo simulação |
| RN-12 | Anexos são texto UTF-8 limitado. | Validação de tamanho, tipo e conteúdo |

---

</details>

## ✅ Requisitos Funcionais

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

| ID | Requisito | Prioridade | Status |
|---|---|---|---|
| RF-01 | Registrar conectores JSON, JSONL, syslog RFC3164/RFC5424, CEF/LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry e Windows Event XML, GCP Audit Logs, Azure Activity Logs e OCSF por cliente. | 🔴 Alta | ✅ Implementado |
| RF-02 | Analisar e normalizar eventos de segurança limitados. | 🔴 Alta | ✅ Implementado |
| RF-03 | Deduplicar por cliente e impressão digital normalizada. | 🔴 Alta | ✅ Implementado |
| RF-04 | Redigir segredos e e-mails antes da persistência. | 🔴 Alta | ✅ Implementado |
| RF-05 | Enriquecer eventos com indicadores de IP, hash e domínio. | 🔴 Alta | ✅ Implementado |
| RF-06 | Versionar regras e correlacionar eventos em janelas temporais. | 🔴 Alta | ✅ Implementado |
| RF-07 | Atribuir severidade aos alertas gerados. | 🔴 Alta | ✅ Implementado |
| RF-08 | Fazer triagem e rotular falsos positivos. | 🔴 Alta | ✅ Implementado |
| RF-09 | Abrir caso a partir de alerta ou diretamente. | 🔴 Alta | ✅ Implementado |
| RF-10 | Atribuir casos a usuários ativos do mesmo cliente. | 🔴 Alta | ✅ Implementado |
| RF-11 | Registrar comentários e evidências em ordem cronológica. | 🔴 Alta | ✅ Implementado |
| RF-12 | Guardar anexos UTF-8 limitados com SHA-256. | 🟡 Média | ✅ Implementado |
| RF-13 | Executar playbooks defensivos em modo simulado. | 🔴 Alta | ✅ Implementado |
| RF-14 | Importar feeds de inteligência JSON e CSV. | 🟡 Média | ✅ Implementado |
| RF-15 | Exibir fila, carga, saúde das fontes e metas de resposta. | 🟡 Média | ✅ Implementado |
| RF-16 | Manter registros redigidos em cadeia SHA-256 por cliente com ID da solicitação. | 🔴 Alta | ✅ Implementado |
| RF-17 | Autenticar com sessões persistentes e revogáveis. | 🔴 Alta | ✅ Implementado |
| RF-18 | Aplicar papéis viewer, analyst, responder e administrador. | 🔴 Alta | ✅ Implementado |
| RF-19 | Reproduzir detecções e um alerta conhecido de ruído benigno. | 🟡 Média | ✅ Implementado |
| RF-20 | Expor os mesmos serviços na interface e na API JSON. | 🔴 Alta | ✅ Implementado |

---

</details>

## ⚡ Requisitos Não Funcionais

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

| ID | Categoria | Requisito | Meta |
|---|---|---|---|
| RNF-01 | 🔐 Segurança | Usar loopback por padrão. | `127.0.0.1` |
| RNF-02 | 🔐 Segurança | Exigir cookie seguro e autorização explícita para acesso remoto. | Apenas no modo remoto |
| RNF-03 | 🔐 Segurança | Usar hashes PBKDF2-SHA256 com salt. | 260.000 iterações |
| RNF-04 | 🔐 Segurança | Exigir token CSRF nas alterações autenticadas. | Todo POST de alteração |
| RNF-05 | 🔐 Segurança | Filtrar consultas de dados por organização. | Cada consulta de serviço |
| RNF-06 | 🔐 Segurança | Limitar JSON malformado e aninhado. | Corpo máximo configurável de 8 MiB |
| RNF-07 | 🔐 Segurança | Limitar lote e taxa de ingestão. | 250 por lote; padrão 1.200/minuto |
| RNF-08 | 🔐 Segurança | Limitar tamanho e formato de anexo. | Padrão 256 KiB; texto UTF-8 |
| RNF-09 | ♿ Acessibilidade | Usar rótulos, foco visível e suporte a movimento reduzido. | Interface principal |
| RNF-10 | 📦 Portabilidade | Evitar pacotes externos no runtime. | Biblioteca padrão Python |
| RNF-11 | 💾 Persistência | Gravar o fluxo de trabalho transacionalmente. | SQLite, chaves e WAL |
| RNF-12 | 🔎 Observabilidade | Retornar ID de solicitação e registrar ações. | Alterações de API |
| RNF-13 | 🧰 Manutenibilidade | Separar parser, regras, identidade e casos. | Limites do pacote |
| RNF-14 | 🧪 Verificação | Testar API, segurança, persistência e fluxos. | `unittest` |

---

</details>

## 🗄️ Modelo de Dados

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

### Diagrama Entidade-Relacionamento

```mermaid
erDiagram
  TENANT ||--o{ USER : owns
  TENANT ||--o{ SOURCE : configures
  TENANT ||--o{ EVENT : stores
  TENANT ||--o{ RULE : versions
  TENANT ||--o{ ALERT : receives
  RULE ||--o{ ALERT : detects
  ALERT ||--o{ ALERT_EVENT : links
  EVENT ||--o{ ALERT_EVENT : supports
  ALERT ||--o| CASE : opens
  USER ||--o{ CASE : assigned
  CASE ||--o{ CASE_COMMENT : documents
  CASE ||--o{ ATTACHMENT : preserves
  CASE ||--o{ TIMELINE : records
  CASE ||--o{ PLAYBOOK_RUN : simulates
  TENANT ||--o{ THREAT_INDICATOR : imports
  TENANT ||--o{ AUDIT_LOG : audits
  USER ||--o{ SESSION : authenticates
  TENANT {
    text id PK "identificador do cliente"
    text name "nome de exibição"
  }
  USER {
    text id PK "identificador do usuário"
    text tenant_id FK "fronteira organizacional"
    text username "login único no cliente"
    text role "viewer, analyst, responder, tenant_admin"
    text password_hash "hash PBKDF2"
  }
  SOURCE {
    text id PK "identificador do conector"
    text tenant_id FK "fronteira organizacional"
    text kind "json, jsonl, syslog, cef, leef, leef"
    integer enabled "controle de admissão"
  }
  EVENT {
    text id PK "identificador do evento"
    text tenant_id FK "fronteira organizacional"
    text fingerprint "hash único no cliente"
    text occurred_at "horário UTC"
    text event_type "tipo normalizado"
  }
  RULE {
    text id PK "identificador lógico"
    integer version PK "versão imutável"
    text matcher "estratégia suportada"
    text severity "severidade do alerta"
  }
  ALERT {
    text id PK "identificador do alerta"
    text rule_id FK "referência à versão da regra"
    text status "new, triaged, closed, false_positive"
    text dedup_key "chave da janela de correlação"
  }
  CASE {
    text id PK "identificador do caso"
    text alert_id FK "alerta de origem opcional"
    text status "estado da investigação"
    text assignee_id FK "usuário do mesmo cliente"
  }
  TIMELINE {
    text id PK "entrada de evidência"
    text case_id FK "caso pai"
    text kind "ação de caso, evidência ou playbook"
    text evidence_json "detalhe redigido"
  }
```

| Armazenamento | Campos principais | Fronteira |
|---|---|---|
| `events` | Fonte, fingerprint, horário, campos normalizados e JSON redigido | Único `(tenant_id, fingerprint)` |
| `rules` | ID, versão, matcher, severidade, janela, estado | Único `(tenant_id, id, version)` |
| `alerts` | Versão da regra, status, severidade, chave e resumo | Chave de deduplicação no cliente |
| `cases` | Alerta, estado, prioridade, responsável, resumo | Consultas e transições filtradas |
| `attachments` | Conteúdo sanitizado, tipo UTF-8, tamanho e SHA-256 | Verificação de cliente e caso |
| `audit_log` | Ator, ação, alvo, ID, JSON redigido e hashes anterior/atual | API somente leitura com integridade |

---

</details>

## 🔄 Fluxos do Sistema

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

### Ingestão de evento e detecção

```mermaid
sequenceDiagram
  autonumber
  actor Analyst as 👤 Analista
  participant API as 🌐 API WSGI
  participant Parser as 🧹 Normalizador
  participant Intel as 🧭 Inteligência
  participant Rule as 🚨 Regras
  participant DB as 🗄️ SQLite
  Analyst->>API: Enviar lote limitado
  API->>API: Verificar sessão, CSRF, papel, cliente e taxa
  API->>Parser: Analisar registro do conector
  Parser->>Parser: Validar campos e redigir segredos
  Parser->>DB: Inserir evento se o fingerprint for novo
  Parser->>Intel: Comparar indicadores do cliente
  Intel-->>Rule: Correspondências de enriquecimento
  Rule->>DB: Correlacionar janela e gravar alerta
  DB-->>Analyst: Aceitos, duplicados, rejeitados e IDs
```

### Alerta para investigação

```mermaid
flowchart TD
  A["Novo alerta"] --> B{"Revisão do analista"}
  B -->|Benigno| C["Classificar falso positivo"]
  B -->|Exige ação| D["Fazer triagem"]
  D --> E["Abrir caso vinculado"]
  E --> F["Atribuir responsável do cliente"]
  F --> G["Adicionar comentário e evidência"]
  G --> H["Executar playbook simulado"]
  H --> I["Resolver caso e encerrar alerta"]
```

### Ciclo de caso

```mermaid
stateDiagram-v2
  [*] --> open
  open --> investigating
  open --> contained
  open --> resolved
  investigating --> contained
  investigating --> resolved
  contained --> investigating
  contained --> resolved
  resolved --> closed
  resolved --> investigating
  closed --> [*]
```

### Simulação de playbook

```mermaid
sequenceDiagram
  autonumber
  actor Responder as 👤 Responder
  participant Case as 🗂️ Serviço de caso
  participant Book as 📋 Playbook
  participant Audit as 🧾 Auditoria
  Responder->>Case: Escolher investigação aberta
  Case->>Book: Validar playbook e papel
  Book->>Book: Criar checklist simulado
  Book->>Case: Gravar execução e evidência na linha do tempo
  Case->>Audit: Registrar ação e identificador da solicitação
  Book-->>Responder: Simulação concluída, sem ação externa
```

---

</details>

## 🔐 Segurança

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

### Controles Implementados

| Controle | Implementação | Efeito |
|---|---|---|
| Autenticação | Hash PBKDF2 e sessões opacas persistidas | Senhas não ficam em texto no SQLite |
| Cookie de sessão | HttpOnly, SameSite Strict, Secure opcional | Reduz exposição a scripts e requisições cruzadas |
| CSRF | Token aleatório por sessão em cada alteração | Rejeita gravações do navegador sem autorização |
| Autorização | Papel explícito antes de toda alteração sensível | Separa leitura, análise, resposta e administração |
| Isolamento | ID do cliente em consulta e mutação | Evita acesso entre organizações |
| Host | Allowlist e bind remoto protegido | Reduz abuso de Host e exposição acidental |
| Limites de entrada | Corpo, lote, profundidade JSON e anexos | Contém registros malformados e grandes |
| Integridade da auditoria | Encadeamento SHA-256 por cliente verificado no diagnóstico e na API | Detecta edições, lacunas e links incorretos |
| Redação | Chaves secretas, tokens e e-mails | Reduz dados sensíveis persistidos |
| Anexos | UTF-8, nome-base, sanitização JSON/CSV | Impede gravação por caminho e rejeita binários |
| Navegador | `textContent`, CSP, `nosniff` e `no-store` | Evita interpretar evento como marcação ativa |

### Limitações de Segurança Conhecidas

> [!WARNING]
> Usuários e senhas incluídos são credenciais sintéticas de demonstração. Troque-as antes de compartilhar uma instância. O WSGI incluído serve para demonstração local, não para produção.

| Limitação | Risco | Mitigação |
|---|---|---|
| Sem SSO ou MFA | Senha local é o único fator | Integrar provedor de identidade aprovado |
| Proteção do SQLite depende do sistema operacional | Administradores locais podem ler ou alterar o banco | Usar volume criptografado e restrito, com backup seguro |
| Sem âncora externa assinada | Dono local do banco pode recalcular a cadeia sem chave | Exportar lotes assinados para armazenamento protegido |
| Sem varredura externa de malware | Anexos textuais validados não passam por antivírus | Manter allowlist e gateway de evidência aprovado |
| Gramática syslog limitada | Mensagens não compatíveis são rejeitadas | Criar parsers testados por formato implantado |
| Limite de login em memória | Contadores reiniciam quando o processo reinicia | Usar limitador compartilhado em múltiplos processos |

---

</details>

## 🚀 Instalação & Execução

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

### Pré-requisitos

- Python 3.11 ou mais recente.
- SQLite 3.24 ou mais recente, disponível pelo módulo `sqlite3` do Python.
- Pasta `data/` gravável ou `SENTINEL_DATA_DIR` configurado.
- Nenhum serviço de rede ou pacote externo é necessário no runtime.

### Build

```powershell
# Execute na raiz do projeto.
python -m pip wheel --no-deps --no-build-isolation . -w .\dist

# Verifique imports e sintaxe Python.
python -m compileall -q sentinel_soc tests tools
```

### Execução

```powershell
# Inicialize o SQLite e confira a prontidão.
python -m sentinel_soc.cli check

# Inicie a interface local e a API REST.
python -m sentinel_soc.cli serve

# Abra http://127.0.0.1:8080 e autentique-se como responder.
# Senha de demonstração: ChangeMe-Responder-8421
```

Comandos disponíveis: `serve`, `check`, `demo`, `config` e `verify-report`. Use `SENTINEL_DATA_DIR` para mudar o diretório do banco. `SENTINEL_MAX_EVENTS`, `SENTINEL_INGEST_PER_MINUTE`, `SENTINEL_MAX_BODY_BYTES` e `SENTINEL_MAX_ATTACHMENT_BYTES` ajustam limites. Bind fora de loopback exige `SENTINEL_ALLOW_REMOTE=1`, `SENTINEL_COOKIE_SECURE=1`, proxy TLS e allowlist `SENTINEL_TRUSTED_HOSTS`.

| Comando | Finalidade |
|---|---|
| `python -m sentinel_soc.cli serve` | Iniciar interface WSGI e API |
| `python -m sentinel_soc.cli check` | Verificar integridade e prontidão do schema |
| `python -m sentinel_soc.cli demo` | Exibir acesso e orientação sintéticos |
| `python -m sentinel_soc.cli config` | Mostrar limites de runtime não secretos |
| `python tools/audit_scale.py` | Listar arquivos e limites de linhas |
| `python -m sentinel_soc.cli verify-report .\data\case-report.json` | Verificar estrutura e checksum local do relatório |

---

</details>

## 🧪 Testes Automatizados

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

### Arquitetura dos Testes

```mermaid
flowchart LR
  A["unittest"] --> B["Contrato da API WSGI"]
  A --> C["Conectores e parsers"]
  A --> D["Cliente, identidade e redação"]
  A --> E["Regras, painel e feeds"]
  A --> F["SQLite e auditoria"]
  A --> G["Fluxo alerta-caso-resposta"]
```

| Arquivo de teste | Cobertura |
|---|---|
| `tests/test_api.py` | Login, CSRF, host, papéis, conectores, integridade da auditoria e troca de senha |
| `tests/test_ingestion.py` | JSON/syslog, propriedade da fonte, redação, deduplicação e limites |
| `tests/test_cef_parser.py`, `test_rfc5424_parser.py`, `test_leef_parser.py`, `test_apache_parser.py`, `test_cloudtrail_parser.py`, `test_kubernetes_audit_parser.py`, `test_suricata_eve_parser.py`, `test_windows_event_parser.py`, `test_zeek_parser.py`, `test_opentelemetry_parser.py`, `test_stix_import.py`, `test_extended_connector_ingestion.py`, `test_gcp_audit_parser.py`, `test_azure_activity_parser.py`, `test_ocsf_parser.py` | CEF, RFC 5424, LEEF, Apache, CloudTrail, GCP, Azure, Kubernetes, OCSF, Suricata, Windows XML, Zeek, OpenTelemetry, STIX, limites, redacao e ingestao integrada |
| `tests/test_rules_and_metrics.py` | Versões, indicadores, falsos positivos e métricas de SLA |
| `tests/test_security_and_tenants.py` | Hash de senha, isolamento, limite JSON e redação |
| `tests/test_storage_and_audit.py`, `tests/test_audit_chain.py` | Schema, exportação, migração antiga, links, adulteração, CSV e utilitários |
| `tests/test_workflow.py`, `tests/test_reporting.py`, `tests/test_report_verifier.py` | Resposta sintética, exportação limitada, verificação de checksum, JSON estrito e detecção de adulteração |

### Executar os Testes

```powershell
# Execute toda a suíte da biblioteca padrão.
python -m unittest discover -s tests -v

# Execute um fluxo ponta a ponta de resposta.
python -m unittest tests.test_workflow.DefensiveWorkflowTests.test_case_can_be_triaged_assigned_documented_and_closed -v

# Reproduza o inventário de arquivos e linhas.
python tools/audit_scale.py
```

### Lista de Aceitação Manual

| Verificação | Resultado esperado |
|---|---|
| Login como `responder` | Painel do cliente atual aparece |
| Iniciar simulação sintética | Eventos normalizados geram alertas |
| Abrir alerta de severidade alta | Caso vinculado e evidências aparecem |
| Atribuir, comentar e anexar texto | Metadados e linha do tempo são atualizados |
| Executar playbook | Simulação gravada sem mudança externa |
| Resolver o caso | Encerramento do caso e do alerta é registrado |
| Verificar o relatório baixado | O verificador offline confere estrutura e checksum, sem afirmar autenticidade da origem |
| Marcar o alerta de ruído | Métricas de falso positivo são atualizadas |
| Entrar no outro cliente | Eventos, indicadores e casos permanecem separados |

---

</details>

## 📊 Métricas & Monitoramento

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

### Métricas da Base de Código

| Métrica | Valor verificado |
|---|---:|
| Arquivos proprios `.py`, `.js` e `.css` inventariados | 62 |
| Arquivos com ao menos 101 linhas efetivas | 62 |
| Linhas efetivas nos arquivos contados | 10.567 |
| Arquivos abaixo de 101 linhas efetivas | 0 |
| Meta de 1.001 arquivos atingida | Nao, 62 arquivos contados |
| Metodos de teste automatizados | 306 |
| Dependências externas de runtime | 0 |

A auditoria reproduzível exclui linhas vazias e comentários isolados de Python, JavaScript e CSS. Lista cada arquivo e qualquer insuficiência. Documentação, configuração, dados, SQLite, caches e saídas geradas não são classificados como código.

### Sinais de Runtime

| Sinal | Origem |
|---|---|
| Eventos aceitos, duplicados e rejeitados | Resposta de ingestão e contagem de eventos |
| Alertas abertos por severidade e idade | `GET /api/dashboard` |
| Violações de metas de resposta | Seção `response_sla` do painel |
| Atualidade dos conectores | Seção `ingestion_health` do painel |
| Atribuição e carga de casos | Lista de carga no painel |
| Falsos positivos | Métrica de qualidade da detecção |
| Ações administrativas e integridade da auditoria | `GET /api/audit` |
| Integridade SQLite, chaves estrangeiras e cadeia | `python -m sentinel_soc.cli check` |

```powershell
# Verifique o banco persistente e o schema.
python -m sentinel_soc.cli check

# Consulte limites efetivos sem exibir segredos.
python -m sentinel_soc.cli config

# Consulte o endpoint de prontidão.
Invoke-RestMethod http://127.0.0.1:8080/api/health

# Revise os arquivos e o estado dos limites.
python tools/audit_scale.py --json
```

| Status | Significado |
|---|---|
| HTTP 200 | Leitura ou alteração concluída |
| HTTP 201 | Caso, conector, playbook ou importação criado |
| HTTP 202 | Lote recebido para ingestão |
| HTTP 400 | Corpo da solicitação ou validação inválida |
| HTTP 401 | Login ausente ou inválido |
| HTTP 403 | Papel ou política CSRF negou a ação |
| HTTP 404 | Recurso inexistente no cliente atual |
| HTTP 409 | Conflito de unicidade ou relação |
| HTTP 429 | Limite de ingestão do cliente atingido |
| HTTP 500 | Erro inesperado; use o ID de solicitação nos logs locais |

---

</details>

## ⚠️ Limitações Conhecidas

<details>
<summary>▶️ <strong>Clique para expandir / recolher esta seção</strong></summary>

> [!IMPORTANT]
> O feed usa IPs de faixas de documentação e nomes reservados `.invalid`. É material de treinamento, não inteligência ativa nem conector de produção.

| Categoria | Problema | Status |
|---|---|---|
| Meta de escala | Os 1.001 arquivos substantivos de codigo e testes solicitados ainda nao existem. | Aberta: auditoria verifica 62 arquivos; faltam 939. |
| Servidor web | `wsgiref` é servidor local demonstrativo sem controles de concorrência de produção. | ⚠️ Aberta |
| Identidade | Contas de exemplo usam senhas documentadas; não há SSO ou MFA. | ⚠️ Aberta |
| Conectores | Adaptadores locais não têm polling agendado nem broker de mensagens. | ➕ Intencional |
| Detecção | Matchers formam conjunto fixo, sem linguagem de expressões do usuário. | ➕ Intencional |
| Syslog | Cobertura limitada de RFC3164 e RFC 5424, sem extensões específicas de cada fornecedor. | ⚠️ Aberta |
| Auditoria | A cadeia detecta edições e lacunas; um administrador local pode recalculá-la sem âncora assinada externa. | ⚠️ Aberta |
| Anexos | Arquivos de texto são validados, sem serviço antivírus. | ⚠️ Aberta |
| Enriquecimento | País vem dos eventos sintéticos; não há geoip ou ASN externo. | ➕ Intencional |
| Backup | Banco em WAL requer backup e restauração compatíveis com SQLite. | ⚠️ Aberta |

> [!TIP]
> O próximo passo de maior valor é adaptar identidade e implantação de produção e exportar auditoria para armazenamento externo protegido.

---

</details>

---

<div align="center">

---

### 🛡️ Sentinel SOC Platform

*Observe com cuidado. Preserve evidências. Responda com aprovação.*

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square)
![SQLite](https://img.shields.io/badge/SQLite-transacional-003B57?style=flat-square)
![Testes](https://img.shields.io/badge/unittest-306%20aprovados-2E7D32?style=flat-square)
![Rede](https://img.shields.io/badge/Runtime-local-00897B?style=flat-square)

<br/>

```
"Uma linha do tempo clara transforma sinais em evidências.
 Uma resposta cuidadosa transforma evidências em aprendizado."
```

</div>
