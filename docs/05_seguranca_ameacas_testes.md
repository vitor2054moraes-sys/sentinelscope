# 5. Plano de segurança, ameaças e testes

Entregável 5 da especificação. O SentinelScope é uma ferramenta que **faz tráfego para sistemas dos outros**: o maior
risco dele não é ser atacado, é **atingir quem não autorizou**. Por isso a maior parte deste plano trata de escopo,
autorização e limites, e só depois da proteção do próprio app.

## O que se protege

1. **Terceiros:** nenhum pacote para alvo fora do escopo autorizado.
2. **O alvo autorizado:** intensidade dentro do combinado (sem derrubar o serviço).
3. **Os dados coletados:** evidências podem conter segredo ou dado pessoal; guardar o mínimo e sempre redigido.
4. **A trilha de auditoria:** precisa provar quem fez o quê, com qual escopo e quando.
5. **O computador do operador:** API e laboratório presos ao loopback.

## Fora do produto (proibido pela especificação, em qualquer fase)

Exploração automática, payload destrutivo, persistência, evasão de controles, roubo de credencial, brute force,
exfiltração. Não existe código, adaptador ou opção para isso, e um pedido de inclusão é recusado.

## Papéis

| Ação | admin | aprovador | operador | leitor |
|---|:-:|:-:|:-:|:-:|
| gerenciar usuários e papéis | sim | | | |
| criar projeto (com confirmação de autorização) | sim | sim | | |
| editar escopo | sim | sim | | |
| solicitar execução (com confirmação) | | | sim | |
| aprovar ou recusar execução (com justificativa) | | sim | | |
| iniciar execução aprovada | | | sim | |
| pausar, retomar, parar | sim | sim | sim | |
| marcar achado (aceito, corrigido, falso positivo; com justificativa) | | sim | sim | |
| ler projetos, achados e auditoria | sim | sim | sim | sim |

Regras extras:

- **Modo passivo (Etapa 1):** a aprovação pode ser da mesma pessoa que solicitou, se ela tiver os dois papéis; a
  auditoria marca `autoaprovacao: true`.
- **Modo ativo (futuro):** aprovador precisa ser **outra pessoa**. Nesta etapa o modo ativo é recusado pelo código.
- Parar é sempre permitido a quem participa da execução: a ação de segurança nunca depende de aprovação.

## Ameaças e controles

| # | Ameaça | Exemplo | Controle | Prova (teste) |
|---|---|---|---|---|
| A1 | Alvo fora do escopo por digitação ou curinga largo | `*`, `*.com`, `*.com.br`, `0.0.0.0/0` | o validador recusa curinga sem base, base que é sufixo público conhecido ou tem 1 rótulo; IP público só até /24 (256 endereços); rede privada só até /16 | `test_escopo.TestCadastro*` |
| A2 | Confusão de parser de URL | `http://app.empresa.example@atacante.invalid/`, `http://atacante.invalid\@app.empresa.example/`, espaço, `%2e%2e` | URL lida **uma vez**, com regras estritas: sem `usuario@`, sem barra invertida, sem caractere de controle, sem `%` no host, sem `.`/`..` codificado no caminho; o objeto normalizado é o mesmo usado para conectar | `test_escopo.TestUrlConfusa` |
| A3 | Subdomínio parecido | `empresa.example.atacante.invalid`, `atacanteempresa.example` | domínio comparado rótulo a rótulo, a partir da direita | `test_escopo.TestDominio` |
| A4 | Forma alternativa do nome | `EMPRESA.EXAMPLE`, `empresa.example.`, `ｅmpresa.example` (letra larga), punycode, homógrafo cirílico | minúsculas, um ponto final retirado (dois ou mais: recusa), IDNA para punycode; a comparação é sempre em ASCII | `test_escopo.TestDominio` |
| A5 | IP em notação alternativa | `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`, `127.0.0.01` | toda forma não canônica de IPv4 é **recusada** (mesmo que caísse num IP do escopo); nome cujo último rótulo é numérico também | `test_escopo.TestNotacaoIp` |
| A6 | IPv6 e IPv4 dentro de IPv6 | `[::ffff:10.0.0.5]` com `10.0.0.5` excluído; `[fe80::1%eth0]` | IPv4 mapeado é convertido e conferido como IPv4 (inclusão **e** exclusão); IPv4 compatível (obsoleto) e zona (`%`) recusados | `test_escopo.TestIpv6` |
| A7 | Nome que resolve para IP fora | `app.empresa.example` → `198.51.100.7` | todos os IPs da resposta precisam estar na allowlist de IPs e fora das exclusões; um IP fora recusa tudo | `test_escopo.TestResolucao` |
| A8 | DNS rebinding (checagem × uso) | 1ª resposta `127.0.0.1`, 2ª `198.51.100.7` | a decisão fixa o IP; o cliente conecta no IP fixado e **não resolve de novo** | `test_escopo.TestRebinding`, `test_passivo_lab` |
| A9 | Endereços sempre perigosos | `169.254.169.254` (metadados de nuvem), multicast, `0.0.0.0`, reservado | categorias proibidas mesmo se alguém as puser no escopo | `test_escopo.TestCategoriasProibidas` |
| A10 | Porta fora da lista | `:22`, `:8443` sem estar listada; porta implícita 80/443 | a porta efetiva (explícita ou do esquema) precisa estar na lista de portas | `test_escopo.TestPortas` |
| A11 | Exclusão ignorada | `/admin` excluído dentro de URL incluída; IP excluído dentro de rede incluída | exclusão sempre vence | `test_escopo.TestExclusao` |
| A11b | Exclusão contornada por outro nome | URL excluída pedida pelo IP; IP de domínio excluído; `/admin;x=1` | a exclusão é conferida pelos IPs resolvidos; o que não dá para conferir (nome que não resolve, curinga com alvo IP) bloqueia; `;parâmetro` de segmento é ignorado ao casar exclusão | `test_escopo.TestExclusaoPorOutroNome`, `TestExclusao.test_parametro_de_segmento_nao_fura_exclusao` |
| A12 | Redirecionamento para fora | `302 Location: http://atacante.invalid/` | o cliente não segue sozinho; o destino é conferido e anotado; fora do escopo = bloqueado sem conexão | `test_passivo_lab.TestRedirecionamento` (dois servidores locais: o de fora recebe zero requisições) |
| A13 | Execução sem autorização ou fora do período | projeto vencido; frase de confirmação errada | projeto exige frase exata; execução confere o período na hora de iniciar **e** antes de cada requisição | `test_projetos` |
| A13b | Continuar como atalho para fugir das regras | continuar uma execução interrompida depois de o escopo mudar, de o período vencer, ou para ganhar orçamento novo de requisições | só de `interrompida`, só com o papel operador; confere de novo aprovação, modo, período e hash do escopo; as requisições já gastas entram nos tetos aprovados (a auditoria grava `requisicao.tentada` antes de conectar, então conta também a que deu erro e a que estava no ar na queda); só os alvos que faltam, pela posição na lista aprovada. A duração máxima conta de novo a cada continuação (decisão desta etapa; o total de requisições e o período continuam valendo) | `test_interrupcao` |
| A14 | Execução sem aprovação | operador inicia direto | estado `aguardando_aprovacao` até um aprovador decidir; modo ativo recusado | `test_projetos` |
| A15 | Intensidade abusiva | taxa alta, milhares de requisições | limites com **teto no código** (valor acima do teto é recusado, não ajustado em silêncio); pausa e parada imediatas | `test_limites` |
| A16 | Segredo em log ou evidência | `Authorization`, `Set-Cookie`, `?token=`, JWT, chave privada, e-mail, CPF | redação antes de gravar auditoria, evidência e resumo | `test_redacao`, `test_passivo_lab` |
| A17 | Adulteração da auditoria | `UPDATE`/`DELETE` numa linha | gatilhos recusam; cadeia de hash detecta edição | `test_auditoria` |
| A18 | Site malicioso usando a API local | página aberta no navegador faz `fetch` para `127.0.0.1:8770` ou usa DNS rebinding | API só em 127.0.0.1; confere `Host` e `Origin`; token em cabeçalho (não cookie); sem CORS | `test_api` |
| A18b | Primeiro acesso tomado por outro | outro programa ou página cria o primeiro usuário antes do adm | só com banco sem usuário e o código do arquivo local (só o hash fica na memória); 5 erros matam o código; usado, o arquivo some; a página de outro site ainda esbarra em `Host`/`Origin`/JSON | `test_app` |
| A18c | Token vazado pela interface | token guardado no disco do navegador, em cookie ou mandado a outro endereço | token só em `sessionStorage`; uma só chamada de rede, só para `/api/` da mesma origem, sem cookie e sem seguir redirecionamento; CSP `connect-src 'self'` | `test_interface` |
| A18d | Impostor na porta do app | outro programa ocupa 127.0.0.1:8770, responde como "SentinelScope" e espera o usuário colar o token na janela que o atalho abre | o atalho manda um desafio aleatório e só abre a janela com o HMAC certo do segredo de `instancia.chave` (pasta de dados, só do dono, gravado só depois do bind e apagado ao sair); sem prova, aviso e nada abre. Um só app por pasta de dados (trava exclusiva em `instancia.lock`, solta pelo sistema se o processo cair): um segundo app noutra porta não marca execução viva como interrompida nem troca o segredo | `test_app` |
| A18e | Token do admin vazado | quem pegou o token (gerenciador de senhas, tela, cópia) entra como admin | segundo fator obrigatório para o admin (pendência na API até cadastrar); token + código abrem sessão curta (8 h, 30 min parada); TOTP de uso único; 5 erros seguidos travam 15 min; códigos de recuperação só como HMAC e de uso único; trocar de celular pede um código válido; ninguém zera o próprio pela API | `test_segundo_fator` |
| A19 | Laboratório exposto na rede | subir com `0.0.0.0` | o laboratório recusa qualquer endereço que não seja loopback | `test_laboratorio` |
| A20 | Injeção de comando no adaptador | alvo `x; rm -rf` virando argumento | adaptadores desligados; quando existirem, argumentos em lista e alvo só da decisão de escopo | `test_adaptadores` (todos desligados e recusam executar) |
| A21 | Ferramenta comprometida (cadeia de suprimentos) | imagem trocada | versão e digest fixos, 2+ semanas, container sem privilégio e sem saída | plano de implantação (fase Docker) |
| A22 | Executável de análise trocado | outro `gitleaks.exe`, `trivy.exe` ou `semgrep.exe` (ou um arquivo do pacote do Semgrep) posto no lugar do instalado; regra do Semgrep trocada | caminho conhecido e sha256 fixado no código, por sistema; conferido no pedido, antes de iniciar e de novo antes de cada pasta; na rodada, o hash é lido pelo handle que trava o arquivo contra escrita, troca e renomeação até o processo começar (Windows); diferente, não roda e vira `ferramenta.erro` | `test_codigo` (`TestBinarioFixado`, `test_executavel_travado_contra_troca`, `test_hash_e_do_que_ficou_travado`, `test_ferramenta_sumiu_depois_do_pedido`) |
| A23 | Pasta fora do escopo ou na rede | caminho relativo, `..`, pasta de rede (`\\servidor`, `//`, `/\servidor`, `\/servidor`, `\\?\UNC`, `\\.\`, unidade mapeada ou `subst` para a rede), atalho simbólico ou junção que aponta para fora ou para a rede, raiz do disco, pasta pessoal inteira, pasta do sistema, arquivo só na nuvem (OneDrive) | `Escopo.verificar_pasta`: primeiro só o texto (fora do escopo nada é aberto e o motivo é um só, para quem só lê não descobrir o que existe); no Windows só letra de unidade + raiz, unidade conferida na tabela do Windows; o caminho é percorrido com `lstat`/`readlink` sem seguir ligações, e ligação para a rede para ANTES do `resolve()` (que já abriria SMB); depois, caminho absoluto resolvido; inclusão larga demais recusada; exclusão vence e uma pasta que contém uma excluída é barrada; URL não vale como pasta nem pasta como URL a pasta com arquivo só na nuvem é recusada antes de rodar (atributos da listagem, sem abrir) | `test_escopo` (`TestPasta`: `test_rede_disfarcada_cai_antes_de_tocar_o_disco`, `test_ligacao_para_rede_bloqueia_sem_seguir`, `test_fora_do_escopo_nao_toca_o_disco`), `test_codigo` (`TestPastaSoLocal`, `test_pasta_fora_e_url_recusadas_no_pedido`) |
| A24 | Ferramenta de análise falando com a rede | atualização da base, consulta de versão, telemetria | Trivy com a base local e as opções de não atualizar, não consultar e não mandar telemetria; ambiente mínimo com um proxy morto em 127.0.0.1 (qualquer HTTP falha na hora); o Gitleaks não usa rede; Semgrep com `--metrics=off`, `--disable-version-check`, `--oss-only`, `SEMGREP_SEND_METRICS=off` e só regras em arquivo local (nunca `--config auto` nem o registro) | `test_codigo` (`test_argumentos_sem_rede_e_sem_shell`, `test_trivy_nao_tenta_rede`, `test_acha_sem_rede_e_a_pasta_nao_esconde`, que sobe um proxy falso e falha se a ferramenta tentar) |
| A25 | Segredo achado indo parar no relatório | o valor do token aparece no achado, na evidência ou na auditoria | Gitleaks com `--redact` e sem guardar o `Match` (com regra própria ele traria o segredo inteiro); do Trivy, o trecho de código nunca é guardado, só a linha já mascarada; tudo passa pela redação do app; caminho fora da pasta vira só o nome do arquivo | `test_codigo` (`test_gitleaks_acha_e_nao_vaza`, `test_gitleaks_nao_guarda_o_trecho`, `test_caminho_de_fora_vira_so_o_nome`) |
| A26 | A pasta analisada mudando a regra da ferramenta | `.gitleaks.toml`, `.gitleaksignore`, comentário `gitleaks:allow`, `.trivyignore`, `trivy.yaml`, `.semgrepignore` ou comentário `nosemgrep` da própria pasta escondendo achados; saída gigante; ferramenta órfã | Gitleaks com `--config` (regra padrão, na pasta de trabalho do app), `--gitleaks-ignore-path` na pasta de trabalho e `--ignore-gitleaks-allow`; Trivy com `--ignorefile` vazio na pasta de trabalho; Semgrep com `--disable-nosem`, `--x-ignore-semgrepignore-files` e `--no-git-ignore`, e só as regras fixadas; o `.gitleaksignore` da raiz, que o Gitleaks sempre lê, vira achado **média** com a conta de linhas; os outros viram aviso informativo de que NÃO foram aplicados; tamanho da saída conferido durante a rodada; no Windows, Job Object que mata a ferramenta se o app morrer; ambiente mínimo; argumentos em lista, sem shell | `test_codigo` (`test_regra_da_pasta_nao_esconde_achado`, `test_trivy_ignora_o_trivyignore_da_pasta`, `test_acha_sem_rede_e_a_pasta_nao_esconde`, `test_configuracao_da_pasta_avisa`, `test_saida_grande_para_durante`, `test_filho_morre_quando_o_trabalho_fecha`, `test_ambiente_minimo`) |
| A27 | ZAP pedindo fora do escopo | link para outro domínio, IP, porta, URL excluída ou https; redirecionamento para fora; outro programa local usando o porteiro | o ZAP só sai pelo porteiro (proxy do app em 127.0.0.1, usuário e senha sorteados por rodada; sem credencial = 407); cada pedido passa por `Escopo.verificar_url`, pela regra "só laboratório" (http em loopback, `motivo_fora_do_lab`) e pelo `get_fixado` com `so_loopback=True`; o contexto do plano é só a origem do alvo | `test_zap` (`test_fora_do_escopo_bloqueado_sem_conexao`, `test_sem_credencial_407_e_nada_sai`, `test_so_laboratorio`, `test_fora_do_laboratorio_recusado_no_pedido`, `TestZapDeVerdade.test_so_get_no_laboratorio_e_nada_fora_do_escopo`) |
| A28 | ZAP enviando ataque | scanner ativo, fuzz, script, envio de formulário, POST/PUT/DELETE | plano gerado pelo app com lista fechada de jobs (`JOBS_PERMITIDOS`, conferida de novo antes de rodar); spider com `postForm`/`processForm` falsos; o porteiro só deixa sair GET (CONNECT recusado, o resto 405); o modo ativo continua recusado no pedido | `test_zap` (`test_so_os_jobs_permitidos`, `test_spider_sem_formulario_e_saida_pelo_porteiro`, `test_connect_e_escrita_recusados`, `test_modo_ativo_continua_desligado`) |
| A29 | ZAP abrindo porta ou falando direto com a rede | proxy/API escutando em 0.0.0.0, callback OAST na rede, conexão direta sem o proxy, checagem de atualização, telemetria | `-host 127.0.0.1`, `oast.callback.localaddr/remoteaddr=127.0.0.1`, `api.enabled=false`, `-silent`, `java.net.useSystemProxies=false`; a vigia de rede confere a cada segundo as portas de todos os processos do Job Object e mata o ZAP em endereço fora do loopback ou em conexão direta a outra porta local (só valem o porteiro, a porta do ZAP e as portas que o próprio processo escuta); netstat que falha ou que nunca mostra a porta do ZAP também conta como violação; violação para a execução inteira, que termina em **erro** (nunca "concluída") | `test_zap` (`TestVigiaDeRede`, `test_violacao_sobe_e_nao_segue_para_o_proximo_alvo`, `test_violacao_de_rede_termina_em_erro`, `TestZapDeVerdade.test_processo_so_em_loopback`) |
| A30 | Instalação do ZAP ou do Java trocada | jar, add-on, `java.exe` ou `jvm.dll` trocado; arquivo a mais | impressão digital = sha256 de cada arquivo das duas instalações, fixada no código; conferida no pedido, ao iniciar e (sem cache, com TODOS os arquivos das duas instalações travados contra escrita até o fim da rodada) antes de cada alvo; diferente, não roda | `test_zap` (`test_instalacao_trocada_ou_ausente_nao_roda`, `test_instalacao_trocada_recusa_pedido_e_inicio`, `TestZapDeVerdade.test_instalacao_continua_a_fixada`) |
| A31 | Relatório do ZAP vazando segredo ou estourando | token na URL ou na evidência; HTML na descrição; relatório gigante; rodada "ok" sem nenhum pedido | só o JSON do próprio ZAP, com teto de tamanho; descrição e solução sem HTML; URL, evidência e textos pela redação; no máximo 3 ocorrências por alerta e 200 alertas por alvo; rodada sem nenhum pedido pelo porteiro, ou relatório vazio, vira erro; usuário e senha do porteiro trocados por `***` na saída do ZAP antes de qualquer registro; porteiro com no máximo 16 pedidos ao mesmo tempo, prazo de socket e fechado no fim do alvo (pedido atrasado não sai) | `test_zap` (`test_normaliza_e_redige`, `test_relatorio_vazio_vira_erro`, `test_porteiro_fechado_nao_deixa_sair`) |

## Limites conhecidos desta etapa

- **Análise de código (Gitleaks, Trivy e Semgrep):**
  - **Troca entre conferir e rodar:** no Windows o executável fica travado contra escrita do hash até o processo
    começar. Fora do Windows não há essa trava: quem escreve na pasta de ferramentas poderia trocar o arquivo no
    intervalo. A troca entre a decisão do escopo e a leitura da pasta (uma ligação trocada nesse meio) também não
    é fechada: a pasta é conferida de novo logo antes de cada rodada.
  - **`.gitleaksignore` da raiz:** o Gitleaks sempre o aplica e não há opção para desligar; o app não escreve na
    pasta analisada. Por isso vira achado média: para ver tudo, analise uma cópia sem o arquivo.
  - **Comentário `trivy:ignore`:** o Trivy honra esse comentário dentro dos arquivos (de configuração, como
    Dockerfile e IaC). O app não procura por ele.
  - **Job Object:** a ferramenta é posta no trabalho logo depois de começar; um processo filho criado nesse
    instante (as duas não criam) escaparia. Fora do Windows, se o app morrer, a ferramenta segue até o tempo dela.
  - **Base do Trivy parada:** a base de vulnerabilidades é a local e o app não a atualiza (atualizar é rede
    externa; a última atualização, à mão e com o ok do adm, é de 16/12/2026). Vulnerabilidade publicada depois disso não aparece. A data da base vai em cada
    achado.
  - **Sem contenção do sistema:** a ferramenta roda como o usuário, sem container. O que limita é o ambiente
    mínimo, a pasta de trabalho própria, o tempo-limite e o proxy morto. Um executável que ignorasse o proxy e
    abrisse conexão direta não seria barrado pelo app: a defesa é o sha256 fixado.
  - **Atalhos dentro da pasta:** a pasta do escopo é conferida, mas se a ferramenta segue atalhos simbólicos que
    estão dentro dela não foi verificado nesta etapa.
  - **Semgrep:** a versão grátis (OSS) devolve "requires login" no lugar do trecho de código, e o app não guarda
    esse campo. A verificação da instalação lê o pacote inteiro (cerca de 1,5 s) uma vez e guarda o resultado pela
    data e tamanho dos arquivos; antes de rodar, o lançador e o `semgrep-core` ficam travados contra escrita e o
    hash é refeito. O Semgrep é um programa em Python: os outros módulos do Python que ele carrega não entram no
    hash.
  - **MobSF e scanner ativo do ZAP:** fichas desligadas, com o motivo em Integrações.
- **ZAP (spider + passivo):**
  - **Só http no laboratório:** https pede túnel CONNECT, que o porteiro recusa; e o alvo só pode ser 127.0.0.1/::1.
  - **O porteiro troca o pedido:** o que sai é o GET do cliente fixado (User-Agent do app, sem os cabeçalhos e
    cookies do ZAP). Página que dependa de cookie de sessão não é vista como o navegador a veria.
  - **Vigia de rede por amostra:** o netstat é lido a cada segundo; uma conexão que abrisse e fechasse entre duas
    leituras não seria vista, e a consulta de DNS sai por outro processo do Windows (o java não aparece nela). A
    defesa principal é que o ZAP não tem outro caminho configurado além do porteiro. Uma regra de firewall de saída
    para o `java.exe` fixado fecharia isso de vez, mas pede administrador e o ok do adm (pergunta no bilhete 04).
    Fora do Windows o ZAP não roda.
  - **Proxy principal do ZAP:** o ZAP mantém o proxy dele em 127.0.0.1 numa porta sorteada (a opção para desligá-lo
    não teve efeito na 2.17.1). Um programa local que o usasse continuaria saindo só pelo porteiro.
  - **Add-ons carregados:** os add-ons instalados (inclusive os de ataque) são carregados pelo ZAP; só não são usados,
    porque o plano não tem esses jobs. Tirar os add-ons da instalação mudaria a impressão fixada: pede ok do adm.
- **Parada imediata:** nenhuma requisição nova começa depois de `parar`; uma requisição já em andamento termina pelo
  tempo-limite (padrão 5 s, teto 15 s), porque a biblioteca padrão não interrompe um socket no meio de uma leitura.
- **Cadeia de hash:** detecta edição, mas quem tem o arquivo do banco pode reescrever a cadeia inteira. Defesa
  planejada: copiar o hash mais recente para fora do banco (âncora) a cada execução.
- **Sufixos públicos:** sem baixar a lista pública de sufixos, o validador usa uma lista pequena embutida e uma regra
  conservadora (base com 2 rótulos cujo primeiro é genérico, como `com.br` ou `co.uk`, é recusada). A lista completa
  depende de download: pergunta ao adm.
- **HTTPS:** o cliente fixa o IP e confere o certificado pelo nome, mas só HTTP foi testado de ponta a ponta (o
  laboratório não tem certificado; gerar um pediria ferramenta não instalada).

## Testes

Tudo com `unittest` da biblioteca padrão: `python -m unittest discover -s tests -v`.

- Testes de escopo **não fazem rede**: o resolvedor é simulado (`tests/apoio.py`).
- Testes de laboratório sobem servidores em `127.0.0.1` numa porta livre e derrubam no fim.
- O resolvedor padrão do app (`ResolvedorSoLocal`) só aceita IP literal e `localhost`: mesmo um erro de teste não
  consegue gerar consulta de DNS externa.

## Portão para ligar testes ativos (decisão futura do adm)

Só depois de **todos** estes itens:

1. todos os testes acima verdes, rodados na máquina do adm;
2. porteiro de escopo implementado, com os mesmos casos de teste por conexão;
3. Docker instalado (ok do adm), containers endurecidos e o teste "worker não sai sem o porteiro" verde;
4. documentação oficial de cada ferramenta lida e anotada na matriz, com a versão fixada;
5. aprovação de outra pessoa para cada execução ativa implementada e testada;
6. ok explícito do adm, registrado por escrito.
