# 3. Matriz ferramenta × finalidade × risco × controles

Entregável 3 da especificação. A finalidade de cada ferramenta é a que o adm escreveu no pedido. **Nenhuma ferramenta
externa foi instalada ou baixada**, e nenhuma documentação externa foi consultada nesta etapa (regra: nada de rede
para fora da máquina). A exceção, pedida pelo adm em 15/12/2026, são o **Gitleaks 8.30.1** e o **Trivy 0.76.1**,
que já estavam instalados neste computador. Eles rodam como análise de código numa pasta local, sem rede, com o
executável conferido por sha256. Por isso, todo fato específico de ferramenta (opções de linha de comando, modos,
formato de saída, licença, versão) está como **"a confirmar na documentação oficial"**: nada aqui foi escrito de
memória como se fosse fato.

## Escala de risco usada aqui

- **R0 — sem contato com o alvo:** consulta fontes de terceiros, não toca o alvo.
- **R1 — contato leve:** poucas requisições normais (como um navegador faria).
- **R2 — contato amplo:** muitas requisições normais (crawling, enumeração de conteúdo, muitas conexões TLS).
- **R3 — intrusivo:** envia entradas feitas para provocar falha ou comportamento inseguro (scanner ativo, templates
  intrusivos, varredura de portas).

Controles **comuns a todas** (valem antes dos específicos da tabela):

1. Alvo só a partir do escopo validado (`sentinelscope/escopo.py`), com IP fixado na decisão.
2. Projeto dentro do período autorizado, confirmação explícita do operador e aprovação de um aprovador.
3. Limites com teto no código: taxa, concorrência, duração, requisições totais e por alvo; pausa e parada imediatas.
4. Container sem privilégio, rede interna sem saída, saída só pelo porteiro de escopo (ver o plano de implantação).
5. Argumentos montados como lista (nunca `shell=True`), sem texto livre do usuário virando opção da ferramenta.
6. Saída da ferramenta passa pela redação antes de virar achado, evidência ou registro.
7. Versão fixa, com 2+ semanas de lançamento e digest da imagem; atualização só com o ok do adm.

## Matriz

| Ferramenta | Finalidade (pedido do adm) | Risco | Controles específicos planejados | Estado nesta etapa |
|---|---|---|---|---|
| **Gitleaks** 8.30.1 | segredos esquecidos no código de uma pasta | R0 (não toca alvo de rede) | só pasta do escopo (tipo `pasta`); sha256 fixado; `--redact`; sem shell; ambiente mínimo; tempo-limite e parada que mata o processo; configuração da própria pasta não é usada e gera aviso | **LIGADA** (análise de código) |
| **Trivy** 0.76.1 | dependências com vulnerabilidade conhecida, configuração insegura (Dockerfile, IaC) e segredos numa pasta | R0 | os mesmos do Gitleaks, mais: base local sem atualizar, sem consulta de versão, sem telemetria e proxy morto em 127.0.0.1; o trecho de código do segredo nunca é guardado | **LIGADA** (análise de código), com a base local de quando foi instalado |
| **Semgrep** 1.182.1 (pip) | análise estática do código (SAST) numa pasta | R0 | os mesmos do Gitleaks, mais: só as 3 regras locais fixadas por sha256 (python, javascript, owasp-top-ten), copiadas para a pasta de trabalho; `--metrics=off`, `--disable-version-check`, `--oss-only`; `.semgrepignore`, `.gitignore` e comentário `nosemgrep` da pasta NÃO valem; proxy morto em 127.0.0.1; instalação conferida por um sha256 do pacote inteiro | **LIGADA** (análise de código), com o ok do adm de 16/12/2026 |
| **MobSF** | análise de app de celular (APK, IPA) | R0 | só o arquivo do app do escopo; análise estática; a dinâmica fica fora | **DESLIGADA**: não instalado; o caminho de instalação usual usa Docker (a confirmar na documentação oficial), que não existe neste computador; não há app de celular no escopo |
| **Checagem passiva própria** (SentinelScope) | cabeçalhos de segurança, flags de cookie, banner de versão, página de erro verbosa | R1 | um GET por URL do escopo; sem seguir redirecionamento (o destino é só anotado e conferido no escopo); corpo lido até 64 KiB; tempo-limite curto | **LIGADA**, e só contra o laboratório local em 127.0.0.1 |
| ProjectDiscovery **Subfinder** | descoberta passiva de subdomínios | R0 no alvo, mas faz tráfego para fontes de terceiros e pode pedir chaves de API dessas fontes | resultado entra como ativo **proposto** (nunca vira alvo sozinho); filtro pelo escopo; chaves (se houver) só no `.env`; lista de fontes a confirmar na documentação oficial | **DESLIGADA**: exige rede externa, proibida nesta etapa |
| ProjectDiscovery **httpx** | identificação e verificação de serviços HTTP/HTTPS | R1 | só alvos já aprovados; opção de limite de taxa e de não seguir redirecionamento: a confirmar na documentação oficial; o porteiro aplica de qualquer jeito | **DESLIGADA**: falta o porteiro de escopo e a imagem fixada |
| ProjectDiscovery **Katana** | crawling de páginas e endpoints, respeitando o escopo | R2 | profundidade e número de páginas com teto; filtro de escopo da própria ferramenta (a confirmar na documentação oficial) **mais** o porteiro, porque o crawler acha links fora do escopo por natureza; envio automático de formulários desligado (se a ferramenta tiver essa função: a confirmar) | **DESLIGADA**: sem o porteiro, um link fora do escopo poderia ser seguido |
| ProjectDiscovery **Nuclei** + nuclei-templates | verificações baseadas em templates | R1 a R3, conforme o template | só uma lista curada de templates, revisada e versionada; templates intrusivos fora por padrão (como a ferramenta marca isso — tags, severidade ou outro campo — a confirmar na documentação oficial); atualização de templates só manual e fixada; aprovação humana por perfil | **DESLIGADA**: falta a curadoria dos templates e a prova de que os intrusivos ficam de fora |
| **OWASP ZAP** | análise dinâmica: spider e scanner passivo/ativo configurável | passivo R1; spider R2; ativo **R3** | só o scanner passivo por padrão; spider com teto de páginas e escopo; **scanner ativo desligado** até a fase de testes ativos, com aprovação de outra pessoa; modo de execução sem interface e API: a confirmar na documentação oficial | **LIGADA só em spider + passivo, contra o laboratório** (19/12/2026, `sentinelscope/zap.py`): ZAP 2.17.1 com o Java Temurin 21.0.13.1, instalados em 16/12/2026 com o sha256 conferido com o publicado; Automation Framework com plano fechado (`-cmd -silent`), saída só pelo porteiro de escopo, vigia de rede e impressão digital das duas instalações. O **scanner ativo segue DESLIGADO** (ficha `zap-ativo`) |
| **ffuf** | descoberta controlada de conteúdo e parâmetros | R2 (muitas requisições) | lista de palavras pequena e revisada; só `GET` de caminhos; **nunca** em formulário de login ou campo de senha (seria brute force, proibido); taxa conservadora; aprovação | **DESLIGADA**: volume alto por natureza; ligar só com teto provado em teste |
| **testssl.sh** | avaliação de TLS/SSL | R2 (muitas conexões TLS); algumas checagens podem ser mais agressivas (quais: a confirmar na documentação oficial) | só checagens de configuração (protocolos, cifras, certificado) por padrão; as que testam vulnerabilidade específica ficam desligadas até revisão | **DESLIGADA**: falta separar, pela documentação oficial, o que é só leitura de configuração |
| **Naabu** ou **Nmap** (opcional) | portas, **só com autorização expressa** | R3 | só as portas da allowlist do projeto, nunca ranges; qualquer modo que peça capacidade extra do sistema (ex.: socket bruto) fica fora; autorização expressa registrada no projeto | **DESLIGADA**: o pedido já diz "somente quando expressamente autorizado" |

## Funções desligadas por padrão e por quê (resumo exigido pela especificação)

"Se uma ferramenta não oferecer controles seguros adequados, desative essa função por padrão e explique o motivo."

| Função | Motivo de ficar desligada |
|---|---|
| Todas as ferramentas externas, menos Gitleaks, Trivy, Semgrep e o ZAP em spider + passivo | não estão instaladas; MobSF pede Docker, e este computador não tem |
| Atualizar a base do Trivy pelo app | é rede externa; o app nunca atualiza. A base é atualizada à mão, uma vez, com o ok do adm (16/12/2026) |
| Scanner ativo do ZAP | envia entradas de ataque (R3); só depois dos testes de escopo e limites e com aprovação de outra pessoa |
| Templates intrusivos do Nuclei | mesmo motivo; a forma de excluí-los precisa ser confirmada na documentação oficial e provada em teste |
| Envio automático de formulários em crawlers | pode criar dados, disparar ações ou cair em login |
| ffuf em qualquer coisa que não seja caminho por `GET` | brute force de credencial é proibido pela especificação |
| Varredura de portas fora da allowlist e por range | "não permita varredura de ranges públicos arbitrários" |
| Seguir redirecionamento automaticamente | o destino pode estar fora do escopo; o SentinelScope anota e confere, não segue |
| Fontes passivas que pedem chave de API | chave nova é credencial; só com o ok do adm e guardada no `.env` |

## Itens a confirmar na documentação oficial (antes de ligar cada adaptador)

Para cada ferramenta, ler a documentação oficial **da versão fixada** e anotar aqui, com a fonte:

1. licença;
2. opção de limite de taxa, de concorrência e de tempo-limite;
3. opção de restringir escopo (domínios, hosts) e de não seguir redirecionamento;
4. formato de saída estruturada (JSON ou outro) para o normalizador;
5. quais funções são intrusivas e como desligá-las;
6. se precisa de capacidade extra no container;
7. se faz tráfego para terceiros (atualizações, telemetria, fontes) e como desligar.
