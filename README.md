# multivendor-network-automation

Automação de rede multivendor em Python: acesso remoto via SSH/API para coleta de dados (ex.: export de configuração) e padronização em massa de dispositivos MikroTik, Cisco e integração com Zabbix.

> Status: estrutura inicial. Ainda não há scripts publicados. Os scripts reais serão adicionados via `/publicar-projeto`, após sanitização de segredos e IPs reais.

## Problema

Configurar e fazer backup de dezenas de dispositivos por SSH, um a um, é lento e sujeito a erro humano. Este repositório centraliza essa rotina em scripts reproduzíveis e auditáveis.

## Arquitetura

```
.
├── src/
│   ├── mikrotik/   # automação RouterOS via SSH (ver src/mikrotik/README.md)
│   ├── cisco/      # reservado, sem scripts ainda
│   └── zabbix/     # reservado, sem scripts ainda
├── config/
│   └── devices_mock.yaml   # inventário de teste com IPs RFC 5737
├── logs/           # saída de execução (*.log ignorados pelo Git)
├── .env.example    # template de variáveis de ambiente
└── requirements.txt
```

Fluxo previsto: o script lê o inventário YAML, obtém credenciais do `.env`, conecta ao dispositivo (Netmiko/Paramiko ou API REST), executa a operação e grava o resultado em `logs/`.

## Tecnologias

- Python 3.9+
- Netmiko / Paramiko: SSH
- requests: APIs REST (Zabbix)
- python-dotenv: credenciais via variáveis de ambiente
- PyYAML: inventário de dispositivos

## Como usar

1. Clone o repositório:
   `git clone https://github.com/rafaeldevnetwork/multivendor-network-automation.git`
2. Crie e ative um ambiente virtual:
   `python -m venv venv`, depois `source venv/bin/activate` (Linux) ou `venv\Scripts\activate` (Windows)
3. Instale as dependências:
   `pip install -r requirements.txt`
4. Configure as variáveis:
   copie `.env.example` para `.env` e preencha os valores localmente.
5. Execute o script desejado (quando publicado):
   `python src/<vendor>/<script>.py`

## Segurança

- `.env`, `secret.key` e logs não são versionados (ver `.gitignore`).
- `config/devices_mock.yaml` usa apenas IPs de documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) e não contém credenciais.
- Inventários e exports reais devem ficar fora do repositório.
