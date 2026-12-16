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
| A19 | Laboratório exposto na rede | subir com `0.0.0.0` | o laboratório recusa qualquer endereço que não seja loopback | `test_laboratorio` |
| A20 | Injeção de comando no adaptador | alvo `x; rm -rf` virando argumento | adaptadores desligados; quando existirem, argumentos em lista e alvo só da decisão de escopo | `test_adaptadores` (todos desligados e recusam executar) |
| A21 | Ferramenta comprometida (cadeia de suprimentos) | imagem trocada | versão e digest fixos, 2+ semanas, container sem privilégio e sem saída | plano de implantação (fase Docker) |

## Limites conhecidos desta etapa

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
