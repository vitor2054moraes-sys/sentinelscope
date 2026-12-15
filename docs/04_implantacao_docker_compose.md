# 4. Plano de implantação local com Docker Compose

Entregável 4 da especificação. **É só plano.** Em 15/12/2026, `docker --version` e `docker compose version`
responderam "command not found": o Docker não está instalado neste computador, e a regra do adm é usar só o que já
existe. Instalar o Docker, baixar imagens ou ferramentas depende do ok do adm (pergunta no bilhete da sessão 01).

O rascunho de `compose` abaixo **não foi testado** e não existe como arquivo no projeto, de propósito, para ninguém
subir por engano. Os nomes das chaves do Compose foram escritos sem consulta à documentação nesta etapa: conferir na
documentação oficial da versão que for instalada antes de usar.

## O que roda hoje sem Docker (Etapa 1)

- API local, checagem passiva e laboratório: processos Python da biblioteca padrão, todos presos em `127.0.0.1`.
- Nenhum container, nenhuma ferramenta externa.

## Serviços planejados

| Serviço | Papel | Rede | Observação |
|---|---|---|---|
| `api` | API + interface + fila em processo | `painel` (porta publicada só em `127.0.0.1`) e `controle` | imagem oficial do Python com versão e digest fixos |
| `porteiro` | proxy de saída que repete a checagem de escopo por conexão | `ferramentas` e `laboratorio` | escrito com a biblioteca padrão; é o **único** caminho dos workers até um alvo |
| `worker-<ferramenta>` | um por ferramenta ou classe (httpx, katana, nuclei, zap, ffuf, testssl) | só `ferramentas` (interna) | recebe a tarefa com alvos já validados; nunca fala direto com o alvo |
| `laboratorio` | app mal configurado do SentinelScope | só `laboratorio` (interna) | o mesmo de `laboratorio/servidor_lab.py` |
| `laboratorio-extra` (opcional) | app vulnerável conhecido para demonstração | só `laboratorio` (interna) | **pergunta ao adm** (qual app e versão); nunca com porta publicada |

O banco continua SQLite num volume da `api`. Trocar para um servidor de banco só se o volume de dados pedir, com o ok
do adm.

## Redes

- `painel`: liga o navegador à `api`. Porta publicada **só** como `127.0.0.1:<porta>:<porta>`, nunca `0.0.0.0`.
- `controle`: `api` ↔ workers (tarefas e resultados). Interna, sem saída.
- `ferramentas`: workers ↔ `porteiro`. Interna, sem saída.
- `laboratorio`: `porteiro` ↔ apps do laboratório. Interna, sem saída.

Nenhuma rede, nesta fase, tem rota para a internet. Quando houver alvo externo autorizado (decisão futura do adm), só
o `porteiro` ganha saída, e só para os IPs do escopo.

## Regras para todos os containers

- usuário sem privilégio (UID fixo, nunca root);
- sistema de arquivos raiz só leitura; `/tmp` em memória com tamanho máximo;
- todas as capacidades do kernel removidas; sem escalada de privilégio (`no-new-privileges`);
- nunca `privileged`, nunca rede do host, nunca o socket do Docker montado;
- limite de CPU, memória e número de processos por container;
- tempo máximo por tarefa aplicado duas vezes: pelo worker (tempo-limite da ferramenta) e pelo orquestrador (para o
  container ao passar do prazo);
- imagem fixada por digest; versão com 2+ semanas de lançamento; atualização só com o ok do adm;
- variáveis de ambiente sem segredo; se um dia houver segredo, por arquivo de segredo montado só no serviço que usa.

## Rascunho (não testado; não é arquivo do projeto)

```yaml
# RASCUNHO — conferir cada chave na documentação oficial do Compose instalado
name: sentinelscope

x-endurecido: &endurecido
  user: "10001:10001"
  read_only: true
  cap_drop: ["ALL"]
  security_opt: ["no-new-privileges:true"]
  pids_limit: 128
  tmpfs: ["/tmp:size=64m"]
  restart: "no"

services:
  api:
    <<: *endurecido
    image: "<python oficial>@sha256:<a confirmar>"
    command: ["python", "-m", "sentinelscope", "api", "--porta", "8770"]
    ports: ["127.0.0.1:8770:8770"]
    networks: [painel, controle]
    volumes: ["dados:/app/dados"]
    cpus: "1.0"
    mem_limit: "512m"

  porteiro:
    <<: *endurecido
    image: "<python oficial>@sha256:<a confirmar>"
    command: ["python", "-m", "sentinelscope", "porteiro"]   # planejado, ainda não existe
    networks: [ferramentas, laboratorio]
    cpus: "0.5"
    mem_limit: "256m"

  worker-httpx:            # um bloco igual para cada ferramenta, todos desligados por padrão (profiles)
    <<: *endurecido
    image: "<imagem oficial da ferramenta>@sha256:<a confirmar>"
    profiles: ["ferramentas-desligadas"]
    networks: [ferramentas]
    environment:
      HTTP_PROXY: "http://porteiro:8771"    # como cada ferramenta aceita proxy: a confirmar na documentação oficial
    cpus: "0.5"
    mem_limit: "256m"

  laboratorio:
    <<: *endurecido
    image: "<python oficial>@sha256:<a confirmar>"
    command: ["python", "-m", "laboratorio.servidor_lab"]  # hoje só aceita loopback: ver a observação abaixo
    networks: [laboratorio]
    cpus: "0.25"
    mem_limit: "128m"

networks:
  painel: {}
  controle:     { internal: true }
  ferramentas:  { internal: true }
  laboratorio:  { internal: true }

volumes:
  dados: {}
```

Observação sobre o laboratório: fora do Docker ele só aceita `127.0.0.1` (o código recusa outro endereço). Dentro de
uma rede interna do Compose ele precisaria escutar na interface do container; isso exigirá uma opção explícita, só
liberada quando o processo souber que está num container de rede interna. Fica para a fase do Docker, com teste.

## Ordem de implantação proposta (quando o adm liberar)

1. Instalar o Docker na versão escolhida pelo adm (regra: 2+ semanas de lançamento, versão anotada no bilhete).
2. Subir só `api` e `laboratorio`, sem nenhuma ferramenta; repetir todos os testes dentro do container.
3. Escrever e testar o `porteiro` (testes de escopo iguais aos do validador, agora por conexão).
4. Ligar um worker por vez, começando pelo de menor risco (httpx, R1), com a documentação oficial lida e anotada na
   matriz; cada um com teste que prova que alvo fora do escopo não recebe nenhuma conexão.
5. Testes ativos (ZAP ativo, templates intrusivos, ffuf, portas): só depois, com o ok do adm.

## Verificação antes de cada subida

- `docker compose config` sem erro e conferido à mão: nenhuma porta em `0.0.0.0`, nenhum `privileged`, toda rede
  além de `painel` com `internal: true`.
- Imagens com digest.
- Teste que tenta, de dentro de um worker, abrir conexão direta para um IP qualquer: precisa falhar.
