# multivendor-network-automation

Automação de rede em Python para equipamentos de rede via SSH. O módulo MikroTik RouterOS (v6 e v7) tem interface web (Flask) e CLI. Cisco e Zabbix estão reservados, sem código.

> Status: `src/mikrotik` contém código publicado (servidor Flask, CLI e interface web). `src/cisco` e `src/zabbix` estão reservados e vazios.

## Problema

Auditar e configurar roteadores MikroTik um a um, pelo Winbox ou pelo terminal, é lento e sujeito a erro humano. Checagens como filtros de BGP, regras de firewall, usuários administrativos e serviços habilitados dependem de quem as executa. Este repositório reúne essas verificações e as operações de configuração em scripts e uma API, com bancos de comandos separados para RouterOS v6 e v7 e validação pós-aplicação na interface web.

## Arquitetura

```
.
├── src/
│   ├── mikrotik/                # módulo publicado (ver src/mikrotik/README.md)
│   │   ├── app.py               # servidor Flask e rotas /api/*
│   │   ├── mikrotik_auditor.py  # CLI de configuração e auditoria
│   │   ├── templates/
│   │   │   └── index.html       # interface web (SPA)
│   │   └── static/
│   │       └── style.css        # estilos da interface web
│   ├── cisco/                   # reservado, sem código
│   └── zabbix/                  # reservado, sem código
├── config/
│   └── devices_mock.yaml        # inventário de exemplo com IPs RFC 5737 (ainda não lido pelo código)
├── logs/                        # reservado; o código atual grava logs em stderr
├── .env.example                 # template de variáveis de ambiente
└── requirements.txt
```

Fluxo do módulo `mikrotik`: o navegador ou o terminal informa host e credenciais; o programa abre uma sessão SSH com Netmiko (`device_type=mikrotik_routeros`), detecta a versão do RouterOS por `/system resource print`, seleciona o banco de comandos da versão, executa os comandos e encerra a sessão. A CLI grava as evidências da auditoria em `evidencias_auditoria/`. Nenhum dado é persistido pela interface web.

### Módulos

| Módulo | Descrição | Status |
|---|---|---|
| `mikrotik` | Interface web (Flask) e CLI para auditoria, configuração, diagnóstico e ações de sistema em RouterOS v6 e v7, via SSH | disponível |
| `cisco` | Reservado para automação de equipamentos Cisco | reservado |
| `zabbix` | Reservado para integração com a API do Zabbix | reservado |

## Tecnologias

- Python 3.9+
- Flask (>= 3.0): servidor web e API JSON do módulo `mikrotik`
- Flask-CORS (>= 4.0): cabeçalhos CORS da API (sem restrição de origem, ver limitações)
- Netmiko (>= 4.3): conexão SSH com `device_type=mikrotik_routeros`
- python-dotenv (>= 1.0): carregamento opcional do `.env`
- JavaScript puro e HTML/CSS na interface web (sem framework)
- Declarados em `requirements.txt` mas não importados pelo código atual: `paramiko`, `requests`, `pyyaml`.
- Sistemas-alvo: MikroTik RouterOS v6 e v7 (`/system resource print` para detecção)

## Como usar

1. Clone o repositório:
   ```bash
   git clone https://github.com/rafaeldevnetwork/multivendor-network-automation.git
   cd multivendor-network-automation
   ```
2. Crie e ative um ambiente virtual:
   ```bash
   python -m venv venv
   source venv/bin/activate        # Linux/macOS
   ```
   ```powershell
   venv\Scripts\Activate.ps1       # Windows (PowerShell)
   ```
3. Instale as dependências:
   ```bash
   pip install -r requirements.txt
   ```
4. Configure as variáveis:
   ```bash
   cp .env.example .env            # Linux/macOS
   ```
   ```powershell
   Copy-Item .env.example .env     # Windows (PowerShell)
   ```
   Preencha os valores localmente. As variáveis `DEVICES_FILE`, `LOG_DIR`, `ZABBIX_URL` e `ZABBIX_API_TOKEN` estão no `.env.example`, mas nenhum código atual as lê.
5. Execute o módulo MikroTik:
   ```bash
   # interface web (http://127.0.0.1:5000)
   python src/mikrotik/app.py

   # CLI interativa
   python src/mikrotik/mikrotik_auditor.py
   ```

Detalhes das rotas, das variáveis lidas por cada programa, das diferenças entre RouterOS v6 e v7 e das limitações estão em [`src/mikrotik/README.md`](src/mikrotik/README.md).

## Segurança

- `.env`, `secret.key`, logs, chaves, exports `.rsc` e `evidencias_auditoria/` não são versionados (ver `.gitignore`).
- `config/devices_mock.yaml` usa apenas IPs de documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) e não contém credenciais.
- A interface web não tem autenticação própria, aceita o host informado pelo cliente, não valida parâmetros no back-end e não usa HTTPS. Execute apenas em rede de gerência confiável, em `127.0.0.1` (padrão), com `FLASK_DEBUG=false`. Detalhes em [`src/mikrotik/README.md`](src/mikrotik/README.md#limitações-conhecidas-e-uso-seguro).
- Inventários reais e exports de equipamentos devem ficar fora do repositório.

## Licença

Distribuído sob a licença MIT. Veja o arquivo [LICENSE](LICENSE).
