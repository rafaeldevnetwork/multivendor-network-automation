# src/mikrotik

Auditor e configurador de roteadores MikroTik RouterOS (v6 e v7) via SSH. Oferece uma interface web (Flask) e uma CLI interativa; ambas usam Netmiko (`device_type=mikrotik_routeros`) e escolhem o banco de comandos conforme a versão detectada no equipamento.

## Visão geral

- **Interface web** (`app.py`): servidor Flask que entrega `templates/index.html` (SPA em JavaScript puro, estilo em `static/style.css`) e expõe uma API JSON em `/api/*`. Cada requisição recebe `host`, `username` e `password` no corpo, abre uma sessão SSH, executa os comandos e fecha a sessão. Nada é persistido no servidor.
- **CLI** (`mikrotik_auditor.py`): programa de terminal com dois fluxos: configuração (7 opções, com confirmação S/N) e auditoria de roteamento, cujo resultado é gravado em arquivo de evidências.
- Os dois arquivos mantêm, cada um, suas próprias funções `conectar_ssh` e `detectar_versao` e seus próprios bancos de comandos. Não há módulo compartilhado.
- Alvo: roteadores MikroTik com o serviço SSH habilitado. Não há código para outros fabricantes neste diretório.

## Funcionalidades

### Interface web: rotas da API

| Rota | Função (`app.py`) | Descrição |
|---|---|---|
| `GET /` | `index` | Renderiza `templates/index.html` |
| `POST /api/test_connection` | `test_connection` | Abre SSH e detecta a versão (`v6` ou `v7`). Erro se a versão não for 6 nem 7 |
| `POST /api/dashboard_metrics` | `get_dashboard_metrics` | Uptime, CPU, memória livre/total, versão, board, usuários ativos, sessões PPP ativas e presença de interfaces wireless |
| `POST /api/interfaces_info` | `get_interfaces_info` | Lista interfaces e os IPs atribuídos a cada uma (alimenta os seletores de interface) |
| `POST /api/audit` | `run_audit` | Executa um cenário de auditoria e retorna saída bruta, saída parseada e recomendações |
| `POST /api/config_options` | `get_config_options` | Lista as configurações disponíveis para `versao` (padrão `v6`), com categoria, parâmetros e indicação de reversão |
| `POST /api/config` | `run_config` | Aplica uma configuração, executa o comando de validação e informa se há reversão |
| `POST /api/revert` | `run_revert` | Executa o comando de reversão estático ou o `revert_cmd_dynamic` enviado pelo cliente |
| `POST /api/ferramentas` | `run_ferramentas` | Executa uma ferramenta de diagnóstico (`ping`, `traceroute`, `mac-ping`, `btest`, `torch`, `ip-scan`, `profile`) |
| `POST /api/test_dns` | `test_dns` | Ping (2 pacotes) a partir do roteador para 8 servidores DNS públicos e ordenação pelo RTT médio |
| `POST /api/wireless_analyze` | `wireless_analyze` | Analisa as interfaces wireless (`/interface wireless print advanced`) |
| `POST /api/wireless_fix` | `wireless_fix` | Aplica a correção de um problema wireless em uma interface |
| `POST /api/system_action` | `system_action` | Envia `/system reboot` ou `/system shutdown` (confirmação `y` enviada automaticamente) |

### Auditoria

Cenários aceitos em `cenario` (`/api/audit`), definidos em `AUDIT_COMMAND_BANK`: `base`, `borda`, `concentrador`, `core`, `seguranca`, `acessos`, `logs` e `completa` (todos os cenários). Valor desconhecido executa apenas `base`.

| Cenário | Coletas |
|---|---|
| `base` | `recursos` (`/system resource print`), `interfaces`, `ips` |
| `borda` | `bgp_config`, `bgp_peers`, `filtros` |
| `concentrador` | `ppp_profiles`, `pppoe_servers`, `ip_pools` |
| `core` | v6: `ospf_networks`; v7: `ospf_interfaces`; `rotas` |
| `seguranca` | `firewall_filter`, `firewall_nat` |
| `acessos` | `usuarios`, `grupos`, `servicos` |
| `logs` | `logs_recentes` (`/log print tail=50`) |

Após a coleta, `analisar_cenario` aplica heurísticas por texto (substring e regex). Não são verificações de conformidade completas:

- `firewall_filter`: sugere regra de `drop` para pacotes `invalid` e restrição de IPs para a porta 22.
- `bgp_config` / `bgp_peers`: alerta se não houver `in-filter` ou `out-filter`; em `bgp_peers`, alerta se não houver sessão `established`.
- `ppp_profiles`: alerta se `only-one=yes` não aparecer.
- `ospf_networks` / `ospf_interfaces`: alerta se `authentication=none` ou ausente.
- `recursos`: alerta se `cpu-load` for maior que 70%.
- `logs_recentes`: procura `login failure`, `link down`, OSPF com `down` ou `state change`, e `failed`.
- `usuarios` / `grupos`: alerta quando o usuário `admin` está no grupo `full` (cruza as duas coletas); alerta crítico para usuário com `password=""`.
- `servicos`: alerta para Telnet, FTP e WWW habilitados, SSH na porta 22 e Winbox na porta 8291.

### Configuração

`CONFIG_COMMAND_BANK` (web) define, por versão, cada configuração com `cmd` (template com `{parametros}`), `validate_cmd` e `revert_cmd`.

- **v6 (21 itens)**: Bridge, porta de bridge, VLAN, endereço IP, rota estática, policy routing, firewall (filter, NAT, mangle, raw), DHCP client, DHCP server completo, IP pool, DNS, PPPoE server, PPP secret, Identity, usuário, BGP básico, OSPF instance, Simple Queue.
- **v7 (22 itens)**: os 21 acima, com sintaxe adaptada onde necessário, mais WireGuard (interface e peer).

Fluxo de `run_config`:

1. Monta o comando substituindo os parâmetros recebidos; remove trechos `chave=""` vazios.
2. Executa o `cmd`.
3. Executa o `validate_cmd`. `is_valid` é `false` se a saída estiver vazia ou contiver `syntax error` ou `no such`.
4. Retorna `has_revert`. Itens sem `revert_cmd` (Identity e BGP básico) não oferecem reversão.

Caso especial: `usuario` com `grupo=_novo_` cria um grupo com `policy` derivado das permissões marcadas (`leitura` → `read`; `escrita` → `write,policy,test`; `winbox` → `winbox,web`; `terminal` → `ssh,telnet,local`; nenhuma marcação → `read`). A reversão remove o usuário e o grupo.

### Ferramentas de diagnóstico

`TOOLS_COMMAND_BANK`:

| Ferramenta | Comando RouterOS |
|---|---|
| `ping` | `/ping {alvo} count={count}` |
| `traceroute` | `/tool traceroute address={alvo} count=1` |
| `mac-ping` | `/tool mac-ping mac-address={alvo} count={count}` |
| `btest` | `/tool bandwidth-test address={alvo} duration={duration}s direction=both protocol=udp` |
| `torch` | `/tool torch interface={alvo} duration={duration}s` |
| `ip-scan` | `/tool ip-scan interface={alvo} duration={duration}s` |
| `profile` | `/tool profile duration={duration}s` |

Padrões: `count=4`, `duration=10`. Timeout de leitura do Netmiko: `max(duration + 5, 30)` segundos. `btest` gera tráfego de teste na rede entre o roteador e o endereço informado.

### Otimizador wireless

`/api/wireless_analyze` identifica:

| `id` | Condição detectada | Correção automática (`/api/wireless_fix`) |
|---|---|---|
| `freq_auto` | `frequency=auto` | Não (fixar canal manualmente) |
| `legacy_rates` | `band` com `2ghz-b/g` | Sim: `band=2ghz-g/n` |
| `width_40mhz_2g` | `channel-width=20/40mhz` em 2 GHz | Sim: `channel-width=20mhz` |
| `wmm_disabled` | `wmm-support=disabled` | Sim: `wmm-support=enabled` |
| `wps_enabled` | `wps-mode` diferente de `disabled` | Sim: `wps-mode=disabled` |

### Ações de sistema

`/api/system_action` aceita `reboot` ou `shutdown`. Erros de socket, EOF ou timeout após o envio são tratados como sucesso, porque o equipamento encerra a conexão ao reiniciar.

## Arquitetura

```mermaid
flowchart LR
    NAV["Navegador<br/>templates/index.html"]
    CLI["CLI<br/>mikrotik_auditor.py"]
    subgraph FLASK["app.py (Flask)"]
        API["Rotas /api/*"]
    end
    NET["Netmiko<br/>ConnectHandler<br/>device_type=mikrotik_routeros"]
    R6["RouterOS v6"]
    R7["RouterOS v7"]
    EVID["evidencias_auditoria/<br/>auditoria_HOST_TIMESTAMP.txt"]

    NAV -->|"HTTP JSON: host, username, password"| API
    API -->|"uma sessão SSH por requisição"| NET
    CLI -->|"prompts interativos"| NET
    CLI -->|"salvar_evidencias()"| EVID
    NET -->|"SSH"| R6
    NET -->|"SSH"| R7
```

A interface web envia credenciais e parâmetros em JSON a cada chamada. A API abre uma conexão SSH por requisição, usa `/system resource print` para detectar a versão, seleciona o banco de comandos correspondente e devolve JSON. A CLI segue o mesmo caminho, sem API, e grava a saída da auditoria em arquivo. A porta SSH é 22 na web; na CLI é configurável por `SSH_PORT`.

## Diferenças RouterOS v6 e v7

O tratamento é feito por dicionários indexados pela versão, sem função de adaptação separada:

- **Detecção**: `detectar_versao()` (`app.py`, linha ~489; `mikrotik_auditor.py`, linha ~131) executa `/system resource print` e aplica a regex `version:\s*(6|7)\.`. Outra versão retorna `None` e a operação é recusada.
- **Seleção**: `AUDIT_COMMAND_BANK.get(versao)`, `CONFIG_COMMAND_BANK.get(versao)` e `COMMAND_BANK[versao]` (CLI).
- **Análise**: `analisar_cenario(..., versao, ...)` recebe a versão, mas não a utiliza (ver docstring). A diferença de saída é tratada pela chave da coleta de OSPF.

| Item | RouterOS v6 | RouterOS v7 | Onde |
|---|---|---|---|
| Auditoria: BGP config | `/routing bgp instance print detail` | `/routing bgp connection print detail` | `AUDIT_COMMAND_BANK` (web) |
| Auditoria: BGP peers/sessões | `/routing bgp peer print detail` | `/routing bgp session print detail` | `AUDIT_COMMAND_BANK` (web) |
| Auditoria: filtros de rota | `/routing filter print detail` | `/routing filter rule print detail` | `AUDIT_COMMAND_BANK` (web) |
| Auditoria: OSPF (chave de saída) | `ospf_networks`: `/routing ospf network print detail` | `ospf_interfaces`: `/routing ospf interface-template print detail` | `AUDIT_COMMAND_BANK` (web); `analisar_cenario` aceita as duas chaves |
| Auditoria: OSPF (CLI) | `ospf_networks`: `/routing ospf network print detail` | `ospf_networks`: `/routing ospf interface-template print detail` (mesma chave) | `COMMAND_BANK` (CLI) |
| Auditoria: BGP e filtros (CLI) | mesmos comandos da web | mesmos comandos da web | `COMMAND_BANK` (CLI) |
| Config: BGP básico | `/routing bgp instance set default as=... router-id=...`; validação `/routing bgp instance print detail` | `/routing bgp template set default ...`; validação `/routing bgp template print detail` | `CONFIG_COMMAND_BANK['v6'/'v7']['bgp']` (web); opção `4` (CLI) |
| Config: policy routing | `/ip route add ... routing-mark=...`; validação filtra por `routing-mark` | `/routing table add name=... fib` seguido de `/ip route add ... routing-table=...`; reversão remove a rota e a tabela | `rota_policy` (web); opção `7` (CLI) |
| Config: OSPF instance | `/routing ospf instance add name=... router-id=...` | igual, com `version=2` | `ospf_instance` (web) |
| Config: WireGuard | não existe no banco | `/interface wireguard add ...` e `/interface wireguard peers add ...` | `wireguard` (web, só v7) |

Diferenças de parsing e saída:

- `parse_mikrotik_output()` (`app.py`, linha ~501) é independente da versão: converte `chave=valor` (com ou sem aspas) em dicionários.
- A coleta de OSPF gera chave diferente por versão (`ospf_networks` na v6 e `ospf_interfaces` na v7 na web). `analisar_cenario` trata as duas chaves.
- O CLI mantém a chave `ospf_networks` nas duas versões; o arquivo de evidências usa essa chave.

## Pré-requisitos

- **Python 3.9 ou superior**. O código usa `typing` (`Optional`, `Dict`, `List`, `Tuple`) e não usa sintaxe posterior identificada.
- **Sistema operacional**: o código não tem caminhos específicos de SO. Os exemplos de comando estão em Bash e PowerShell.
- **Dependências**: `pip install -r requirements.txt` a partir da raiz do repositório, com o ambiente virtual ativo.
- **RouterOS**: serviço SSH habilitado (`/ip service`, serviço `ssh`) e acessível a partir da estação de execução. Versões 6 e 7 são aceitas; outras são recusadas.
- **Usuário SSH**: o código não declara o conjunto mínimo de permissões. Os comandos executados incluem leitura (`/system resource`, `/log`, `/user`), escrita (`/ip address`, `/ip firewall`, `/user add` e outros) e `/system reboot` e `/system shutdown`. Como referência, o próprio código cria grupos com `read`, `write,policy,test`, `winbox,web` e `ssh,telnet,local`. Use um usuário dedicado com o menor privilégio que cubra as operações desejadas.

## Variáveis de ambiente

Copie `.env.example` (raiz) para `.env` e preencha localmente. O `.env` é carregado com `python-dotenv` se o pacote estiver instalado; variáveis já exportadas no shell têm precedência. Valores `<...>` do `.env.example` são ignorados pela CLI.

| Variável | Padrão no código | Lida por | Descrição |
|---|---|---|---|
| `FLASK_HOST` | `127.0.0.1` | web (`app.py`) | Endereço de bind do servidor. `0.0.0.0` expõe em todas as interfaces; só use em rede de gerência confiável |
| `FLASK_PORT` | `5000` | web | Porta do servidor (1 a 65535). Valor inválido encerra o programa |
| `FLASK_DEBUG` | `false` | web | Modo debug do Flask (`true/false`, `1/0`, `yes/no`, `on/off`). O debugger permite execução remota de código; mantenha `false`. Se estiver ativo com host diferente de loopback, o programa emite aviso |
| `ROUTER_USER` | vazio | CLI | Usuário sugerido no prompt. Enter aceita o valor. Não é lido pela web |
| `ROUTER_PASS` | vazio | CLI | Senha usada se o usuário pressionar Enter no prompt de senha. Não é lida pela web. Se estiver preenchida no `.env`, a senha fica em texto puro nesse arquivo |
| `SSH_PORT` | `22` | CLI | Porta SSH do roteador (1 a 65535). A web usa a porta 22 fixa e não lê esta variável |
| `SSH_TIMEOUT` | padrão do Netmiko | CLI | Timeout de conexão em segundos (1 a 3600), passado como `conn_timeout`. A web não lê esta variável |
| `AUDIT_EVIDENCE_DIR` | `evidencias_auditoria` | CLI | Pasta das evidências da auditoria, relativa ao diretório de execução |

A senha nunca é gravada pelo programa em nenhum arquivo. A CLI pede a senha com `getpass`; a web a recebe em cada requisição e não a persiste no servidor. Os nomes de variável de `ROUTER_USER` e `ROUTER_PASS` são sugestões de prompt na CLI; nenhuma credencial é obtida delas pela web.

## Como executar

### Preparação

Linux ou macOS (Bash), a partir da raiz do repositório:

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Windows (PowerShell), a partir da raiz do repositório:

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

### (a) Interface web

```bash
python src/mikrotik/app.py
```

Abra `http://127.0.0.1:5000` no navegador. Com as variáveis padrão, o servidor escuta somente em loopback e sem debug.

Para alterar host ou porta sem editar o `.env`:

```bash
FLASK_PORT=5001 python src/mikrotik/app.py
```

```powershell
$env:FLASK_PORT = "5001"
python src/mikrotik/app.py
```

Variáveis exportadas no shell têm precedência sobre o `.env`.

### (b) CLI

```bash
python src/mikrotik/mikrotik_auditor.py
```

Sequência de prompts:

1. `Digite o IP do roteador:`
2. `Digite o usuário:`, ou `Digite o usuário [<ROUTER_USER>]:` se `ROUTER_USER` estiver definida.
3. `Digite a senha:` (oculta), ou `Digite a senha [Enter para usar ROUTER_PASS]:` se `ROUTER_PASS` estiver definida.
4. `Opção (1 ou 2):`
   - `1` (configurar): mostra o menu com as opções `1` a `7` e `0 - Sair`. Depois pede `Escolha a opção desejada:`, um `Digite o valor para '<parâmetro>':` por parâmetro, exibe o comando e pede `Confirma a execução? (S/N):`. Só executa com `S` (aceita minúscula).
   - `2` (auditoria): executa os 5 comandos de roteamento (`bgp_config`, `bgp_peers`, `ospf_networks`, `routing_filters`, `ipv6_routes`), grava o arquivo de evidências e informa o resultado. O caminho do arquivo aparece nas mensagens de log (stderr).

Opções de configuração da CLI: Identity, IP em interface, rota estática, BGP básico, VLAN, regra de firewall de drop por IP de origem e policy routing. A CLI não valida nem reverte as alterações.

### Evidências da auditoria

Arquivo gerado em `AUDIT_EVIDENCE_DIR` (padrão `evidencias_auditoria/`):

```
auditoria_<host>_<AAAAMMDD_HHMMSS>.txt
```

Estrutura (modelo, não é saída real):

```text
====================================================
RELATÓRIO DE AUDITORIA - MIKROTIK ROUTEROS
Host: <host>
Data: <DD/MM/AAAA HH:MM:SS>
====================================================

--- [ BGP_CONFIG ] ---
<saída do comando /routing bgp ... print detail>

----------------------------------------------------
```

Cada coleta ocupa uma seção `--- [ CHAVE ] ---`. Se um comando falhar, a seção contém `Erro ao executar comando '<comando>': <mensagem>`. O arquivo contém dados reais do equipamento e não deve ser versionado nem compartilhado sem revisão.

### Testes

O repositório não contém suíte de testes automatizados.

## Estrutura

```
src/mikrotik/
├── app.py                  # servidor Flask e rotas /api/*
├── mikrotik_auditor.py     # CLI interativa (configuração e auditoria)
├── templates/
│   └── index.html          # interface web (SPA em JavaScript puro)
└── static/
    └── style.css           # estilos da interface web
```

## Limitações conhecidas e uso seguro

A aplicação web foi escrita para uso em rede de gerência confiável. Os pontos abaixo são consequências do código atual:

- **Sem autenticação própria.** A única credencial é a do roteador, enviada em cada requisição. Quem alcançar a porta pode disparar qualquer rota da API.
- **Servidor como proxy SSH.** O `host` vem do cliente. O servidor abre conexão SSH para qualquer endereço informado, com as credenciais enviadas.
- **Injeção de comando RouterOS.** Os comandos são montados com `str.format` a partir de parâmetros do cliente em `run_config`, `run_ferramentas`, `run_revert` (`revert_cmd_dynamic`) e `wireless_fix` (nome da interface em f-string). Não há validação no back-end. A validação existe apenas no navegador e pode ser contornada por qualquer cliente HTTP.
- **`/api/revert` executa comando enviado pelo cliente.** Se `revert_cmd_dynamic` estiver presente no corpo, o texto é executado no roteador após `format`.
- **CORS aberto.** `CORS(app)` é chamado sem restrição de origem.
- **Senha em trânsito e no navegador.** A senha vai no corpo JSON a cada chamada, por HTTP (a aplicação não configura TLS). A página guarda host, usuário e senha em `sessionStorage`, em texto puro, e restaura a sessão ao recarregar.
- **XSS na saída do roteador.** A saída bruta é inserida com `innerHTML` (`<code>${saida}</code>` em `templates/index.html`, linha ~475). Texto vindo do roteador, como entradas de log, pode conter HTML.
- **Ações destrutivas sem confirmação no servidor.** `reboot` e `shutdown` pedem confirmação apenas no navegador (`confirm()`). `/api/config` e `/api/revert` executam sem confirmação adicional.
- **Servidor de desenvolvimento.** A aplicação usa `app.run()` do Flask, sem servidor WSGI de produção configurado.
- **Dependência externa no navegador.** A página carrega a fonte Inter do Google Fonts. Em ambientes sem saída para a internet, a fonte não é carregada.
- **Análise heurística.** As recomendações são verificações por texto. Podem gerar falsos positivos e falsos negativos e não substituem uma auditoria de conformidade.
- **Ferramentas geram carga.** `btest`, `torch`, `ip-scan` e `profile` consomem recursos do roteador. `/api/test_dns` envia ICMP a oito IPs públicos a partir do equipamento.
- **Evidências sem sanitização de nome.** O nome do arquivo da CLI usa o host informado sem validação.
- **Compatibilidade de wireless.** `/interface wireless` é o caminho usado para as interfaces sem distinção entre v6 e v7.

Uso recomendado:

- Execute apenas em rede de gerência confiável.
- Mantenha o padrão `FLASK_HOST=127.0.0.1` e não exponha a porta à internet. Se for necessário acesso remoto, use um proxy reverso com autenticação e TLS, ou restrição de IP na frente da aplicação.
- Mantenha `FLASK_DEBUG=false`. O debugger do Werkzeug permite execução remota de código.
- Use um usuário SSH dedicado, com o menor privilégio necessário, em vez de `admin`.
- Não use a interface web em estações compartilhadas. A senha permanece no `sessionStorage` durante a sessão.
- Revise as evidências antes de compartilhá-las. Elas contêm usuários, regras de firewall e outras informações do equipamento.

## Segurança do repositório

- `.env`, `*.rsc`, `*.key`, `*.log` e `evidencias_auditoria/` estão no `.gitignore` e não são versionados.
- O `.env.example` contém somente placeholders.
- Exports de RouterOS (`/export`) podem conter segredos, como senhas, chaves e PSKs. Revise antes de versionar qualquer arquivo desse tipo.
