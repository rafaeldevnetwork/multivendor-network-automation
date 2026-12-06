# src/mikrotik

Scripts de automação para dispositivos MikroTik (RouterOS) via SSH.

> Status: estrutura pronta, sem scripts. Os scripts reais serão adicionados
> via `/publicar-projeto` após sanitização e revisão. Este diretório não contém
> código de produção ainda.

## Pré-requisitos

- Python 3.9+
- Dependências instaladas a partir da raiz: `pip install -r requirements.txt`
- SSH habilitado no RouterOS (`/ip service` com `ssh` ativo) e acessível a partir da estação de execução
- Usuário dedicado de automação com o menor privilégio necessário

## Configuração

1. Copie `.env.example` para `.env` na raiz e preencha `ROUTER_USER` e `ROUTER_PASS`.
2. Para testes, use `config/devices_mock.yaml` (IPs RFC 5737, não roteáveis).
   Para ambiente real, aponte `DEVICES_FILE` no `.env` para um inventário mantido fora do repositório.
3. `device_type` esperado pelo Netmiko para estes equipamentos: `mikrotik_routeros`.

## Execução

Padrão previsto, a partir da raiz do repositório (com o venv ativo):

```
python src/mikrotik/<script>.py
```

A lista de scripts e seus parâmetros será documentada aqui conforme forem publicados.

## Logs

A saída de execução deve ser gravada em `logs/`. Arquivos `*.log` são ignorados pelo Git.

## Segurança

- Nunca commitar `.env`, senhas, chaves SSH ou exports de configuração com dados reais.
- Exports de RouterOS podem conter segredos (usuários, PSKs, chaves); revise antes de versionar.
