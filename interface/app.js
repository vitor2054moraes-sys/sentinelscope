// SentinelScope — interface. Fala só com a API local da mesma origem (/api/...), com o token no cabeçalho
// Authorization. O token fica em sessionStorage (some quando a janela fecha); nunca no armazenamento permanente nem em cookie.
// Com o segundo fator, o que fica é o token de SESSÃO (token + código do celular); o token do usuário fica só na memória
// enquanto a tela pede o código.
"use strict";

(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const el = (tag, attrs = {}, ...filhos) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
    }
    for (const f of filhos) e.append(f);
    return e;
  };
  const texto = (t) => document.createTextNode(t);
  const SEV = [
    ["critica", "Crítica"], ["alta", "Alta"], ["media", "Média"], ["baixa", "Baixa"], ["informativa", "Informativa"],
  ];
  const ROT_SEV = Object.fromEntries(SEV);
  const ORDEM_SEV = Object.fromEntries(SEV.map(([id], i) => [id, i]));
  const ROT_STATUS = { aberto: "Aberto", aceito: "Aceito", corrigido: "Corrigido", falso_positivo: "Falso positivo" };
  const ROT_ESTADO = {
    aguardando_aprovacao: "aguardando aprovação", aprovada: "aprovada", recusada: "recusada", executando: "executando",
    pausada: "pausada", parada: "parada", concluida: "concluída", erro: "erro", interrompida: "interrompida",
  };
  const RODANDO = new Set(["executando", "pausada"]);
  const selo = (sev) => el("span", { class: `sev sev-${sev}`, text: ROT_SEV[sev] || sev });
  const fraseCriacao = (nome) => `Confirmo que tenho autorização por escrito para avaliar os ativos do projeto ${nome}`;
  const normalizar = (t) => t.trim().replace(/\s+/g, " ");
  const hora = (iso) => (iso ? new Date(iso).toLocaleString("pt-BR") : "—");
  const paraIso = (local) => new Date(local).toISOString().replace(/\.\d{3}Z$/, "Z");
  const json = (t, padrao) => { try { return JSON.parse(t); } catch (e) { return padrao; } };

  // ------------------------------------------------------------------ estado
  const E = {
    token: sessionStorage.getItem("sentinelscope.token") || "", eu: null, saude: null, projetos: [],
    pid: Number(sessionStorage.getItem("sentinelscope.projeto")) || null, projeto: null, escopo: { hash: "", itens: [] },
    achados: [], execucoes: [], ferramentas: [],
  };
  const tem = (papel) => !!E.eu && E.eu.papeis.includes(papel);
  const podeControlar = () => tem("admin") || tem("aprovador") || tem("operador"); // execucao.controlar
  let acompanhar = null;

  // ------------------------------------------------------------------ API (a única porta de rede da página)
  async function api(metodo, caminho, corpo) {
    if (!caminho.startsWith("/api/")) throw new Error("caminho fora da API local");
    const opcoes = { method: metodo, cache: "no-store", credentials: "omit", redirect: "error", headers: {} };
    if (E.token) opcoes.headers.Authorization = `Bearer ${E.token}`;
    if (metodo === "POST") {
      opcoes.headers["Content-Type"] = "application/json";
      opcoes.body = JSON.stringify(corpo || {});
    }
    const r = await fetch(caminho, opcoes);
    const carga = await r.json().catch(() => ({}));
    if (r.status === 401 && E.eu) sair("A sessão não vale mais (venceu, ficou parada demais, ou o usuário foi desativado).");
    if (!r.ok) throw Object.assign(new Error(carga.erro || `erro ${r.status}`), { carga, status: r.status });
    return carga;
  }
  const avisar = (alvo, msg, ok = false) => {
    const m = typeof alvo === "string" ? $(alvo) : alvo;
    m.textContent = msg;
    m.classList.toggle("erro", !!msg && !ok);
  };

  // ------------------------------------------------------------------ entrada
  function mostrarEntrada(msg) {
    $("#app").hidden = true;
    $("#tela-entrada").hidden = false;
    $("#form-primeiro").hidden = !(E.saude && E.saude.primeiro_acesso);
    $("#form-entrar").hidden = false;
    $("#painel-token").hidden = true;
    $("#painel-fator").hidden = true;
    $("#e-codigo-campo").hidden = !tokenComFator;
    if (msg) avisar("#msg-entrar", msg);
  }
  function sair(msg) {
    if (E.token.startsWith("s1.")) api("POST", "/api/sair", {}).catch(() => {});   // a sessão cai no servidor também
    E.token = ""; E.eu = null; tokenComFator = "";
    $("#e-codigo").value = "";
    $("#aviso-recuperacao").hidden = true;
    sessionStorage.removeItem("sentinelscope.token");
    clearInterval(acompanhar);
    for (const d of $$("dialog[open]")) d.close();
    $("#guia").hidden = true;
    mostrarEntrada(msg);
  }
  async function entrar(token) {
    E.token = token;
    try {
      E.eu = await api("GET", "/api/eu");
    } catch (e) {
      E.token = "";
      throw e;
    }
    sessionStorage.setItem("sentinelscope.token", token);
    if (E.eu.precisa_2fa) { mostrarPendenciaFator(); return; }
    $("#tela-entrada").hidden = true;
    $("#app").hidden = false;
    $("#e-token").value = "";
    $("#quem-nome").textContent = E.eu.nome;
    $("#quem-papeis").textContent = E.eu.papeis.join(", ");
    aplicarPapeis();
    await carregarTudo();
    mostrar();
    clearInterval(acompanhar);
    acompanhar = setInterval(acompanharExecucoes, 1500);
    perguntarInterrompidas().catch(() => {}).finally(guiaNoPrimeiroAcesso);
  }
  let tokenComFator = "";   // o token do usuário, só na memória, enquanto a tela pede o código do celular
  async function abrirSessao(codigo) {
    E.token = tokenComFator;
    let r;
    try { r = await api("POST", "/api/sessao", { codigo }); } finally { E.token = ""; }
    tokenComFator = "";
    $("#e-codigo").value = "";
    $("#e-codigo-campo").hidden = true;
    await entrar(r.token_sessao);
    if (r.recuperacao_restantes !== undefined) {
      const a = $("#aviso-recuperacao");
      a.replaceChildren(el("strong", { text: `Você entrou com um código de recuperação; restam ${r.recuperacao_restantes}.` }),
        texto(" Se perdeu o celular, configure o novo em Configurações → Segundo fator (Trocar de celular) e gere códigos novos."));
      a.hidden = false;
    }
  }
  $("#form-entrar").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const token = $("#e-token").value.trim();
    const codigo = $("#e-codigo").value.trim();
    if (!token) { avisar("#msg-entrar", "Cole o token do seu usuário."); return; }
    if (tokenComFator && tokenComFator !== token) { tokenComFator = ""; $("#e-codigo-campo").hidden = true; }
    try {
      if (tokenComFator) {
        if (!codigo) { avisar("#msg-entrar", "Digite o código de 6 dígitos do aplicativo (ou um código de recuperação)."); return; }
        await abrirSessao(codigo);
      } else await entrar(token);
      avisar("#msg-entrar", "", true);
    } catch (e) {
      if (!tokenComFator && e.carga && e.carga.precisa_codigo) {
        tokenComFator = token;
        $("#e-codigo-campo").hidden = false;
        $("#e-codigo").focus();
        avisar("#msg-entrar", "Este usuário tem segundo fator: digite o código do aplicativo autenticador.", true);
      } else avisar("#msg-entrar", `Não entrou: ${e.message}.`);
    }
  });
  let tokenNovo = "";
  $("#form-primeiro").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      const r = await api("POST", "/api/primeiro-acesso", { nome: $("#p-nome").value.trim(), codigo: $("#p-codigo").value.trim() });
      tokenNovo = r.token;
      $("#token-novo").textContent = r.token;
      $("#form-primeiro").hidden = true;
      $("#form-entrar").hidden = true;
      $("#painel-token").hidden = false;
      avisar("#msg-primeiro", "", true);
    } catch (e) { avisar("#msg-primeiro", `Recusado: ${e.message}.`); }
  });
  const copiar = async (valor, msg) => {
    try { await navigator.clipboard.writeText(valor); avisar(msg, "Copiado.", true); } catch (e) { avisar(msg, "Não deu para copiar: selecione o texto e copie à mão."); }
  };
  $("#b-copiar-token").addEventListener("click", () => copiar(tokenNovo, "#msg-token"));
  $("#b-guardei").addEventListener("click", async () => {
    const t = tokenNovo;
    tokenNovo = "";
    $("#token-novo").textContent = "";
    try { await entrar(t); } catch (e) { mostrarEntrada(`Não entrou: ${e.message}.`); }
  });
  $("#b-sair").addEventListener("click", () => sair("Você saiu. O token não ficou guardado nesta janela."));

  function aplicarPapeis() {
    $("#form-autorizacao").hidden = !tem("admin") && !tem("aprovador");
    $("#form-item").hidden = !tem("admin") && !tem("aprovador");
    $("#assistente").closest(".painel").hidden = !tem("operador");
    $("#painel-usuarios").hidden = !tem("admin");
    $("#b-desligar").hidden = !podeControlar();
    $("#nota-desligar").textContent = podeControlar()
      ? "Fechar esta janela não desliga o app: ele segue no ar neste computador. Para desligar, use “Desligar o app”, no topo."
      : "Fechar esta janela não desliga o app: ele segue no ar neste computador. Quem desliga é um usuário admin, aprovador ou operador.";
  }

  // ------------------------------------------------------------------ navegação
  const secoes = $$("main > section");
  function mostrar() {
    const id = (location.hash || "#visao-geral").slice(1);
    if (id === "conteudo") return; // link "Pular para o conteúdo": não troca de seção
    // a rota (#achados) não é o id da seção (s-achados): assim o navegador não rola sozinho até a âncora
    const alvo = secoes.find((s) => s.dataset.rota === id) || secoes[0];
    for (const s of secoes) s.hidden = s !== alvo;
    for (const a of $$(".menu a")) {
      if (a.getAttribute("href") === `#${alvo.dataset.rota}`) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    if (E.eu && alvo.dataset.rota === "evidencias") evidencias();
    if (E.eu && alvo.dataset.rota === "auditoria") auditoria();
    $("#conteudo").focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
  window.addEventListener("hashchange", mostrar);

  // ------------------------------------------------------------------ carga
  async function carregarTudo() {
    const [saude, projetos, ferramentas] = await Promise.all([api("GET", "/api/saude"), api("GET", "/api/projetos"),
      api("GET", "/api/ferramentas")]);
    E.saude = saude; E.projetos = projetos; E.ferramentas = ferramentas;
    if (!E.projetos.some((p) => p.id === E.pid)) E.pid = E.projetos.length ? E.projetos[E.projetos.length - 1].id : null;
    faixaEstado(); seletorProjeto(); integracoes(); perfisDeCodigo();
    await Promise.all([carregarProjeto(), usuarios(), fatorConta()]);
  }
  async function carregarProjeto() {
    if (E.pid) sessionStorage.setItem("sentinelscope.projeto", String(E.pid));
    if (!E.pid) {
      E.projeto = null; E.escopo = { hash: "", itens: [] }; E.achados = []; E.execucoes = [];
    } else {
      const [p, esc, ach, exs] = await Promise.all([api("GET", `/api/projetos/${E.pid}`),
        api("GET", `/api/projetos/${E.pid}/escopo`), api("GET", `/api/projetos/${E.pid}/achados`),
        api("GET", `/api/projetos/${E.pid}/execucoes`)]);
      E.projeto = p; E.escopo = esc; E.achados = ach; E.execucoes = exs;
    }
    desenharProjeto();
    await Promise.all([atividades(), bloqueios()]);
  }
  function desenharProjeto() {
    const nome = E.projeto ? E.projeto.nome : "Nenhum projeto ainda: crie um em Alvos e escopo";
    $$("[data-projeto-nome]").forEach((e) => { e.textContent = nome; });
    $("#w-frase-ajuda").textContent = E.projeto ? `Frase: “${E.projeto.frase_execucao}”` : "Escolha um projeto primeiro.";
    cartoes(); grafico(); detalheProjeto(); tabelaEscopo(); tabelaExecucoes(); filtrosAchados(); tabelaAchados();
    quadro(); relatorio();
    if (!$("#s-evidencias").hidden) evidencias();
    if (!$("#s-auditoria").hidden) auditoria();
  }
  function faixaEstado() {
    const f = $("#faixa-estado");
    f.replaceChildren(texto("Modo passivo · testes ativos desligados · conexões só em 127.0.0.1"));
    if (E.saude.laboratorio) f.append(texto(` · laboratório local em ${E.saude.laboratorio}`));
    $("#b-escopo-lab").hidden = !E.saude.laboratorio;
    $("#w-lab").hidden = !E.saude.laboratorio;
  }
  function seletorProjeto() {
    const s = $("#projeto-atual");
    s.replaceChildren(...E.projetos.map((p) => el("option", { value: String(p.id), text: p.nome, selected: p.id === E.pid })));
    if (!E.projetos.length) s.append(el("option", { value: "", text: "nenhum projeto" }));
  }
  $("#projeto-atual").addEventListener("change", async (ev) => {
    E.pid = Number(ev.target.value) || null;
    $("#detalhe-achado").hidden = true;
    try { await carregarProjeto(); } catch (e) { avisar("#msg-execucoes", e.message); }
  });

  // ------------------------------------------------------------------ visão geral
  function cartoes() {
    const abertos = E.achados.filter((a) => a.status === "aberto");
    const esperando = E.execucoes.filter((x) => x.estado === "aguardando_aprovacao").length;
    const graves = abertos.filter((a) => a.severidade === "critica" || a.severidade === "alta").length;
    const itens = [
      ["Projetos", String(E.projetos.length), E.projeto ? `este vai até ${hora(E.projeto.fim)}` : "nenhum ainda"],
      ["Itens no escopo", String(E.escopo.itens.length), `${E.escopo.itens.filter((i) => i.efeito === "excluir").length} exclusões`],
      ["Achados abertos", String(abertos.length), `${graves} críticos ou altos`],
      ["Execuções", String(E.execucoes.length), `${esperando} aguardando aprovação`],
    ];
    $("#cartoes").replaceChildren(...itens.map(([r, v, n]) =>
      el("div", { class: "cartao" }, el("div", { class: "rotulo", text: r }), el("div", { class: "valor", text: v }),
        el("div", { class: "nota", text: n }))));
  }

  function grafico() {
    const NS = "http://www.w3.org/2000/svg"; // espaço de nomes do SVG (não é endereço de rede)
    const svg = (tag, attrs = {}) => {
      const e = document.createElementNS(NS, tag);
      for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
      return e;
    };
    const abertos = E.achados.filter((a) => a.status === "aberto");
    const total = abertos.length;
    const dados = SEV.map(([id, rotulo]) => ({ id, rotulo, n: abertos.filter((a) => a.severidade === id).length }));
    const maximo = Math.max(...dados.map((d) => d.n), 1);
    const passo = maximo <= 5 ? 1 : maximo <= 12 ? 2 : 5;
    const topo = Math.ceil(maximo / passo) * passo;
    const L = 520, rotX = 96, area = 370, alt = 20, vao = 14, cima = 8;
    const H = cima + dados.length * (alt + vao) + 18;
    const raiz = svg("svg", { viewBox: `0 0 ${L} ${H}`, "aria-hidden": "true" });
    const x = (v) => rotX + (v / topo) * area;
    for (let v = 0; v <= topo; v += passo) {
      raiz.append(svg("line", { class: v === 0 ? "linha-base" : "grade-linha", x1: x(v), x2: x(v), y1: cima - 4, y2: H - 18 }));
      const t = svg("text", { class: "rot-grade", x: x(v), y: H - 4, "text-anchor": "middle" });
      t.textContent = String(v);
      raiz.append(t);
    }
    const dica = el("div", { class: "dica", hidden: true });
    const caixa = $("#grafico");
    dados.forEach((d, i) => {
      const y = cima + i * (alt + vao);
      const rot = svg("text", { class: "rot-eixo", x: rotX - 10, y: y + alt / 2 + 4, "text-anchor": "end" });
      rot.textContent = d.rotulo;
      raiz.append(rot);
      const w = Math.max(x(d.n) - rotX, d.n ? 2 : 0);
      if (w > 0) {
        const r = Math.min(4, w); // ponta arredondada só no fim do dado; a base fica reta, presa à linha de base
        const caminho = `M${rotX},${y} h${w - r} a${r},${r} 0 0 1 ${r},${r} v${alt - 2 * r} a${r},${r} 0 0 1 -${r},${r} h-${w - r} z`;
        raiz.append(svg("path", { class: "barra", d: caminho, fill: `var(--sev-${d.id})`, "data-sev": d.id }));
      }
      const val = svg("text", { class: "rot-valor", x: rotX + w + 6, y: y + alt / 2 + 4 });
      val.textContent = String(d.n);
      raiz.append(val);
      const alvo = svg("rect", { class: "alvo-hover", x: 0, y: y - vao / 2, width: L, height: alt + vao, tabindex: "0",
        "aria-label": `${d.rotulo}: ${d.n} achados abertos` });
      const mostrarDica = (cx, cy) => {
        const pct = total ? Math.round((d.n / total) * 100) : 0;
        dica.textContent = `${d.rotulo}: ${d.n} achado${d.n === 1 ? "" : "s"} aberto${d.n === 1 ? "" : "s"} (${pct}%)`;
        dica.hidden = false;
        const b = caixa.getBoundingClientRect();
        dica.style.left = `${Math.min(cx - b.left + 12, b.width - dica.offsetWidth - 4)}px`;
        dica.style.top = `${cy - b.top - 36}px`;
        caixa.classList.add("com-foco");
        $$(".barra", raiz).forEach((p) => p.classList.toggle("em-foco", p.dataset.sev === d.id));
      };
      const esconder = () => { dica.hidden = true; caixa.classList.remove("com-foco"); };
      alvo.addEventListener("pointermove", (ev) => mostrarDica(ev.clientX, ev.clientY));
      alvo.addEventListener("pointerleave", esconder);
      alvo.addEventListener("focus", () => {
        const b = alvo.getBoundingClientRect();
        mostrarDica(b.left + rotX + w, b.top + vao / 2);
      });
      alvo.addEventListener("blur", esconder);
      raiz.append(alvo);
    });
    caixa.replaceChildren(raiz, dica);
    $("#grafico-resumo").textContent = "Achados abertos por severidade: " + dados.map((d) => `${d.rotulo} ${d.n}`).join(", ") + ".";
    const tabela = el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Severidade" }),
      el("th", { class: "num", text: "Achados abertos" }), el("th", { class: "num", text: "Parcela" }))),
    el("tbody", {}, ...dados.map((d) => el("tr", {}, el("td", {}, selo(d.id)), el("td", { class: "num", text: String(d.n) }),
      el("td", { class: "num", text: `${total ? Math.round((d.n / total) * 100) : 0}%` })))));
    $("#grafico-tabela").replaceChildren(tabela);
  }
  $("#alternar-tabela").addEventListener("click", (ev) => {
    const tabela = $("#grafico-tabela");
    tabela.hidden = !tabela.hidden;
    $("#grafico").hidden = !tabela.hidden;
    ev.currentTarget.setAttribute("aria-pressed", String(!tabela.hidden));
    ev.currentTarget.textContent = tabela.hidden ? "Ver como tabela" : "Ver como gráfico";
  });

  async function atividades() {
    const q = E.pid ? `?projeto=${E.pid}&limite=12` : "?limite=12";
    const lista = await api("GET", `/api/auditoria${q}`).catch(() => []);
    $("#atividades").replaceChildren(...(lista.length ? lista.map((a) => el("li", {},
      el("time", { text: new Date(a.horario).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" }) }),
      el("span", { text: `${a.usuario} · ${a.acao} · ${a.resultado}` }))) : [el("li", { text: "Nada registrado ainda." })]));
  }

  // ------------------------------------------------------------------ alvos e escopo
  const SEM_NOME = "Dê um nome ao projeto para ver a frase.";
  $("#a-nome").addEventListener("input", () => {
    const nome = normalizar($("#a-nome").value);
    $("#a-frase-ajuda").textContent = nome ? `Frase: “${fraseCriacao(nome)}”` : SEM_NOME;
  });
  $("#a-frase-ajuda").textContent = SEM_NOME;
  $("#form-autorizacao").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = $("#msg-autorizacao");
    if (!$("#a-ini").value || !$("#a-fim").value) { avisar(msg, "Defina o início e o fim do período."); return; }
    try {
      const p = await api("POST", "/api/projetos", {
        nome: $("#a-nome").value, responsavel: $("#a-resp").value, objetivo: $("#a-obj").value,
        autorizacao_ref: $("#a-ref").value, inicio: paraIso($("#a-ini").value), fim: paraIso($("#a-fim").value),
        confirmacao: $("#a-frase").value,
      });
      E.pid = p.id;
      $("#form-autorizacao").reset();
      $("#a-frase-ajuda").textContent = SEM_NOME;
      await carregarTudo();
      avisar(msg, `Projeto “${p.nome}” registrado e escolhido.`, true);
    } catch (e) { avisar(msg, `Recusado: ${e.message}.`); }
  });
  function detalheProjeto() {
    const dl = $("#detalhe-projeto");
    if (!E.projeto) { dl.replaceChildren(el("dt", { text: "Projeto" }), el("dd", { text: "nenhum ainda" })); return; }
    const p = E.projeto;
    const agora = new Date();
    const vigente = p.estado === "ativo" && new Date(p.inicio) <= agora && agora < new Date(p.fim);
    dl.replaceChildren(...[["Nome", p.nome], ["Responsável", p.responsavel], ["Autorização", p.autorizacao_ref],
      ["Período", `${hora(p.inicio)} a ${hora(p.fim)}`], ["Objetivo", p.objetivo]].flatMap(([r, v]) =>
      [el("dt", { text: r }), el("dd", { text: v })]),
    el("dt", { text: "Situação" }), el("dd", {}, el("span", { class: `estado ${vigente ? "ok" : "bloqueado"}`,
      text: vigente ? "dentro do período" : "fora do período: nada executa" })));
  }
  function tabelaEscopo() {
    const itens = E.escopo.itens;
    $("#tabela-escopo").replaceChildren(...(itens.length ? itens.map((i) => el("tr", {},
      el("td", {}, el("span", { class: `estado ${i.efeito === "excluir" ? "bloqueado" : "ok"}`,
        text: i.efeito === "excluir" ? "Excluído" : "Incluído" })),
      el("td", { text: i.tipo }), el("td", { class: "mono", text: i.valor }))) :
      [el("tr", {}, el("td", { colspan: "3", text: E.projeto ? "Escopo vazio: tudo é bloqueado." : "Escolha ou crie um projeto." }))]));
    $("#hash-escopo").textContent = E.escopo.hash
      ? `Hash do escopo: ${E.escopo.hash.slice(0, 16)}… (mudar o escopo invalida pedidos já aprovados)` : "";
  }
  async function adicionarItem(efeito, tipo, valor, observacao) {
    if (!E.pid) throw new Error("escolha ou crie um projeto primeiro");
    return api("POST", `/api/projetos/${E.pid}/escopo`, { efeito, tipo, valor, observacao });
  }
  $("#form-item").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      const item = await adicionarItem($("#i-efeito").value, $("#i-tipo").value, $("#i-valor").value, $("#i-obs").value);
      $("#i-valor").value = "";
      $("#i-obs").value = "";
      await carregarProjeto();
      avisar("#msg-item", `Adicionado: ${item.efeito} ${item.tipo} ${item.valor}.`, true);
    } catch (e) { avisar("#msg-item", `Recusado: ${e.message}.`); }
  });
  $("#b-escopo-lab").addEventListener("click", async () => {
    const u = new URL(E.saude.laboratorio);
    const feitos = [];
    try {
      for (const [tipo, valor] of [["ip", u.hostname], ["porta", u.port]]) {
        if (E.escopo.itens.some((i) => i.efeito === "incluir" && i.tipo === tipo && i.valor === valor)) continue;
        await adicionarItem("incluir", tipo, valor, "laboratório local do SentinelScope");
        feitos.push(`${tipo} ${valor}`);
      }
      await carregarProjeto();
      avisar("#msg-item", feitos.length ? `Incluídos: ${feitos.join(" e ")}.` : "O laboratório já estava no escopo.", true);
    } catch (e) { avisar("#msg-item", `Recusado: ${e.message}.`); }
  });
  const ehUrl = (alvo) => /^https?:\/\//i.test(alvo);
  const conferir = (alvo) => api("POST", `/api/projetos/${E.pid}/verificar`, ehUrl(alvo) ? { url: alvo } : { pasta: alvo });
  $("#form-conferir").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!E.pid) { avisar("#msg-conferir", "Escolha ou crie um projeto primeiro."); return; }
    try {
      const d = await conferir($("#c-url").value.trim());
      avisar("#msg-conferir", d.permitido ? `Permitido: ${d.motivo}.` : `Bloqueado: ${d.motivo}.`, d.permitido);
      await bloqueios();
    } catch (e) { avisar("#msg-conferir", `Recusado: ${e.message}.`); }
  });
  async function bloqueios() {
    if (!E.pid) { $("#tabela-bloqueios").replaceChildren(); return; }
    const lista = (await api("GET", `/api/auditoria?projeto=${E.pid}&limite=200`).catch(() => []))
      .filter((a) => a.resultado === "bloqueado" || a.resultado === "negado").slice(0, 15);
    $("#tabela-bloqueios").replaceChildren(...(lista.length ? lista.map((a) => el("tr", {},
      el("td", { class: "mono", text: hora(a.horario) }), el("td", { class: "mono", text: a.acao }),
      el("td", {}, el("span", { class: "estado bloqueado", text: a.resultado }),
        texto(" " + (json(a.detalhes_json, {}).motivo || "")))))
      : [el("tr", {}, el("td", { colspan: "3", text: "Nenhuma recusa registrada." }))]));
  }

  // ------------------------------------------------------------------ pedido de execução
  let passo = 1;
  const PASSOS = 4;
  const alvosDigitados = () => $("#w-alvos").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  function atualizarPassos() {
    $$(".passo").forEach((p) => { p.hidden = Number(p.dataset.passo) !== passo; });
    $$("#passos li").forEach((li, i) => {
      if (i + 1 === passo) li.setAttribute("aria-current", "step");
      else li.removeAttribute("aria-current");
      li.classList.toggle("feito", i + 1 < passo);
    });
    $("#w-voltar").disabled = passo === 1;
    $("#w-avancar").textContent = passo === PASSOS ? "Enviar para aprovação" : "Avançar";
  }
  async function conferirAlvos() {
    const saida = $("#w-conferencia");
    saida.replaceChildren();
    let bloqueados = 0;
    for (const alvo of alvosDigitados()) {
      const d = await conferir(alvo);
      if (!d.permitido) bloqueados += 1;
      saida.append(el("li", { class: d.permitido ? "" : "bloqueado",
        text: `${d.permitido ? "Permitido" : "Bloqueado"}: ${alvo} — ${d.motivo}` }));
    }
    return bloqueados;
  }
  $("#w-conferir").addEventListener("click", async () => {
    if (!E.pid) { avisar("#msg-assistente", "Escolha ou crie um projeto primeiro."); return; }
    try { await conferirAlvos(); avisar("#msg-assistente", "", true); } catch (e) { avisar("#msg-assistente", e.message); }
  });
  $("#w-lab").addEventListener("click", () => {
    const base = E.saude.laboratorio.replace(/\/$/, "");
    $("#w-alvos").value = ["/", "/sobre", "/erro", "/antigo"].map((c) => base + c).join("\n");
  });
  const perfilEscolhido = () => ($$('input[name="perfil"]').find((r) => r.checked) || {}).value || "checagem-passiva";
  const nomeFerramenta = (id) => (E.ferramentas.find((f) => f.id === id) || { nome: id }).nome;
  function perfisDeCodigo() {
    for (const id of ["gitleaks", "trivy", "semgrep", "zap"]) {
      const f = E.ferramentas.find((x) => x.id === id);
      const ligada = Boolean(f && f.ligada);
      const radio = $(`#w-perfil-${id}`);
      radio.disabled = !ligada;
      if (!ligada && radio.checked) $('input[name="perfil"][value="checagem-passiva"]').checked = true;
      $(`#w-op-${id}`).classList.toggle("desligada", !ligada);
      const estado = $(`#w-estado-${id}`);
      estado.className = `estado ${ligada ? "ok" : "desligada"}`;
      estado.textContent = ligada ? (f.versao ? `ligada, versão ${f.versao}` : "ligada") : "desligada";
      estado.title = ligada ? "" : (f ? f.motivo_desligada : "");
    }
  }
  function limites() {
    return {
      taxa_por_segundo: Number($("#w-taxa").value), concorrencia: Number($("#w-conc").value),
      requisicoes_total: Number($("#w-total").value), requisicoes_por_alvo: Number($("#w-alvo").value),
      duracao_s: Number($("#w-dur").value) * 60, tempo_limite_s: Number($("#w-tempo").value),
    };
  }
  async function conferirPasso() {
    if (!E.pid) return "escolha ou crie um projeto primeiro";
    if (passo === 1) {
      if (!alvosDigitados().length) return "escreva pelo menos um alvo (URL ou pasta)";
      const bloqueados = await conferirAlvos();
      if (bloqueados) return `${bloqueados} alvo(s) fora do escopo: tire da lista ou ajuste o escopo`;
    }
    if (passo === 2) {
      const f = perfilEscolhido();
      const urls = alvosDigitados().filter(ehUrl).length, pastas = alvosDigitados().length - urls;
      if ((f === "checagem-passiva" || f === "zap") && pastas) return `${f === "zap" ? "o ZAP" : "a checagem passiva"} só aceita URLs: volte e tire as pastas, ou escolha Gitleaks, Trivy ou Semgrep`;
      if (f !== "checagem-passiva" && f !== "zap" && urls) return `${nomeFerramenta(f)} só aceita pastas locais: volte e tire as URLs, ou escolha o perfil passivo`;
    }
    if (passo === 3) {
      const l = limites();
      if (![l.concorrencia, l.requisicoes_total, l.requisicoes_por_alvo].every(Number.isInteger))
        return "concorrência e contagens de requisições precisam ser inteiras";
      if (Object.values(l).some((v) => !(v > 0))) return "todo limite precisa ser maior que zero";
    }
    if (passo === 4 && normalizar($("#w-frase").value) !== E.projeto.frase_execucao) return "a confirmação não confere: nada é pedido";
    return null;
  }
  $("#w-voltar").addEventListener("click", () => {
    passo = Math.max(1, passo - 1);
    avisar("#msg-assistente", "", true);
    atualizarPassos();
  });
  $("#w-avancar").addEventListener("click", async () => {
    let erro;
    try { erro = await conferirPasso(); } catch (e) { erro = e.message; }
    avisar("#msg-assistente", erro ? `Não dá para seguir: ${erro}.` : "", !erro);
    if (erro) return;
    if (passo < PASSOS) { passo += 1; atualizarPassos(); return; }
    try {
      const ex = await api("POST", `/api/projetos/${E.pid}/execucoes`, {
        alvos: alvosDigitados(), confirmacao: $("#w-frase").value, limites: limites(), modo: "passivo",
        ferramenta: perfilEscolhido(),
      });
      passo = 1;
      atualizarPassos();
      $("#w-frase").value = "";
      $("#w-conferencia").replaceChildren();
      E.execucoes = await api("GET", `/api/projetos/${E.pid}/execucoes`);
      desenharProjeto();
      avisar("#msg-assistente", `Execução #${ex.id} pedida: agora aguarda aprovação (lista abaixo).`, true);
    } catch (e) { avisar("#msg-assistente", `Recusado: ${e.message}.`); }
  });

  // ------------------------------------------------------------------ execuções
  function tabelaExecucoes() {
    const corpo = $("#tabela-execucoes");
    if (!E.execucoes.length) {
      corpo.replaceChildren(el("tr", {}, el("td", { colspan: "6", text: "Nenhuma execução neste projeto." })));
      return;
    }
    corpo.replaceChildren(...E.execucoes.map((x) => {
      const alvos = json(x.alvos_json, []);
      const r = json(x.resumo_json, {});
      const andamento = x.progresso ? `${x.progresso.requisicoes} requisição(ões) até agora`
        : r.requisicoes != null ? `${r.requisicoes} req · ${r.achados} achados · ${r.bloqueios} bloqueios${r.parada ? " · " + r.parada : ""}` : "—";
      const acoes = el("div", { class: "botoes" });
      const botao = (rot, fn, classe) => {
        const b = el("button", { type: "button", text: rot, class: classe || "" });
        b.addEventListener("click", fn);
        acoes.append(b);
      };
      if (x.estado === "aguardando_aprovacao" && tem("aprovador")) {
        const just = el("input", { "aria-label": `Justificativa da decisão da execução ${x.id}`,
          placeholder: "justificativa (obrigatória)", autocomplete: "off" });
        acoes.append(just);
        botao("Aprovar", () => decidir(x.id, "aprovada", just.value));
        botao("Recusar", () => decidir(x.id, "recusada", just.value), "perigo");
      }
      if (x.estado === "aprovada" && tem("operador")) botao("Iniciar", () => controlar(x.id, "iniciar"), "primario");
      if (x.estado === "executando") botao("Pausar", () => controlar(x.id, "pausar"));
      if (x.estado === "pausada") botao("Retomar", () => controlar(x.id, "retomar"));
      if (RODANDO.has(x.estado)) botao("Parar", () => controlar(x.id, "parar"), "perigo");
      if (x.estado === "interrompida" && tem("operador")) botao("Continuar", () => continuar(x.id, "#msg-execucoes"), "primario");
      if (x.estado === "interrompida" && podeControlar()) botao("Não continuar", () => encerrar(x.id, "#msg-execucoes"), "perigo");
      const cls = ["concluida", "aprovada"].includes(x.estado) ? "ok" : ["recusada", "parada", "erro"].includes(x.estado) ? "bloqueado" : "";
      const qual = x.ferramenta && x.ferramenta !== "checagem-passiva" ? ` · ${nomeFerramenta(x.ferramenta)}` : "";
      return el("tr", {}, el("td", { text: `#${x.id}${qual}` }), el("td", { class: "mono", text: hora(x.solicitada_em) }),
        el("td", { class: "mono lista-alvos", text: alvos.join("\n") }),
        el("td", {}, el("span", { class: `estado ${cls}`, text: ROT_ESTADO[x.estado] || x.estado })),
        el("td", { text: andamento }), el("td", {}, acoes));
    }));
  }
  async function decidir(eid, decisao, justificativa) {
    try {
      await api("POST", `/api/execucoes/${eid}/decisao`, { decisao, justificativa });
      await recarregarExecucoes();
      avisar("#msg-execucoes", `Execução #${eid} ${decisao}.`, true);
    } catch (e) { avisar("#msg-execucoes", `Recusado: ${e.message}.`); }
  }
  async function controlar(eid, acao) {
    try {
      await api("POST", `/api/execucoes/${eid}/${acao}`, {});
      await recarregarExecucoes();
      avisar("#msg-execucoes", {
        iniciar: `Execução #${eid} iniciada.`, pausar: `Execução #${eid} pausada: nada novo começa.`,
        retomar: `Execução #${eid} retomada.`, parar: `Execução #${eid} parada.`,
      }[acao], true);
    } catch (e) { avisar("#msg-execucoes", `Recusado: ${e.message}.`); }
  }
  // ------------------------------------------------------------------ interrompidas e desligar
  const descrever = (x) => `Execução #${x.id} (projeto ${x.projeto_nome}): ${x.alvos_feitos} de ${x.alvos_total} alvo(s) feitos, ` +
    `${x.requisicoes} requisição(ões)` + (x.parada ? ` — ${x.parada}` : "");
  async function continuar(eid, msg) {
    try {
      await api("POST", `/api/execucoes/${eid}/continuar`, {});
      avisar(msg, `Execução #${eid} continuando: só os alvos que faltam.`, true);
      await recarregarExecucoes();
      return true;
    } catch (e) { avisar(msg, `Não continuou: ${e.message}.`); return false; }
  }
  async function encerrar(eid, msg) {
    try {
      await api("POST", `/api/execucoes/${eid}/encerrar`, {});
      avisar(msg, `Execução #${eid} encerrada (fica como parada).`, true);
      await recarregarExecucoes();
      return true;
    } catch (e) { avisar(msg, `Recusado: ${e.message}.`); return false; }
  }
  // Pergunta uma vez por janela: "Decidir depois" (ou Esc) não pergunta de novo até a janela fechar.
  async function perguntarInterrompidas() {
    if (!podeControlar() || sessionStorage.getItem("sentinelscope.perguntou")) return;
    const { interrompidas } = await api("GET", "/api/execucoes/pendentes");
    if (!interrompidas.length) return;
    const lista = $("#d-interrompidas-lista");
    lista.replaceChildren(...interrompidas.map((x) => {
      const li = el("li", {}, el("p", { text: descrever(x) }));
      const botoes = el("div", { class: "botoes" });
      const tirar = () => { li.remove(); if (!lista.children.length) $("#d-interrompidas").close(); };
      if (tem("operador")) {
        const b = el("button", { type: "button", class: "primario", text: "Continuar" });
        b.addEventListener("click", async () => { if (await continuar(x.id, "#msg-interrompidas")) tirar(); });
        botoes.append(b);
      } else botoes.append(el("span", { class: "ajuda", text: "Continuar exige o papel operador." }));
      const n = el("button", { type: "button", class: "perigo", text: "Não continuar" });
      n.addEventListener("click", async () => { if (await encerrar(x.id, "#msg-interrompidas")) tirar(); });
      botoes.append(n);
      li.append(botoes);
      return li;
    }));
    avisar("#msg-interrompidas", "", true);
    $("#d-interrompidas").showModal();
  }
  $("#d-interrompidas").addEventListener("close", () => sessionStorage.setItem("sentinelscope.perguntou", "1"));

  // ------------------------------------------------------------------ guia de primeiro acesso
  // Aparece sozinho só no primeiro acesso de cada usuário (o servidor guarda que já viu); "Guia rápido" reabre.
  const GUIA = [
    { titulo: "Bem-vindo ao SentinelScope", alvo: null, rota: "visao-geral",
      texto: "Este guia mostra, em poucos passos, para que serve cada parte da tela. O SentinelScope é para avaliações de segurança autorizadas: só confere o que está no escopo de um projeto, e nada sai deste computador. Dá para pular agora e rever quando quiser no botão “Guia rápido”, no topo." },
    { titulo: "Faixa de estado", alvo: "#faixa-estado", rota: "visao-geral",
      texto: "Mostra o modo do app: passivo, com os testes ativos desligados e conexões só em 127.0.0.1 (este computador)." },
    { titulo: "Menu", alvo: ".menu ul", rota: "visao-geral",
      texto: "Leva às seções, na ordem do trabalho: definir o escopo, pedir a varredura, ver os achados e as evidências, e por fim o relatório." },
    { titulo: "Projeto", alvo: "#projeto-atual", rota: "visao-geral",
      texto: "Todo trabalho pertence a um projeto. Escolha aqui em qual você está: as outras telas mostram só os dados dele." },
    { titulo: "Registrar a autorização", alvo: "#form-autorizacao", rota: "alvos",
      texto: "O primeiro passo é criar o projeto com a autorização: responsável, documento, período e a frase de confirmação. Fora do período, nada roda. Criar projeto exige o papel admin ou aprovador." },
    { titulo: "Escopo", alvo: "#form-item", rota: "alvos",
      texto: "O escopo é a lista do que pode ser avaliado: domínio, IP, rede, URL, porta ou uma pasta local (para Gitleaks, Trivy e Semgrep). “Excluir” vence “Incluir”, e o que não está no escopo é bloqueado." },
    { titulo: "Conferir um alvo", alvo: "#form-conferir", rota: "alvos",
      texto: "Mostra, sem conectar em nada, se uma URL ou pasta está dentro do escopo e o motivo." },
    { titulo: "Pedir uma varredura", alvo: "#assistente", rota: "varreduras",
      texto: "O pedido tem 4 passos: alvos, perfil (passivo, Gitleaks, Trivy ou Semgrep), limites e a frase de confirmação. Ele não roda sozinho: vai para aprovação." },
    { titulo: "Execuções", alvo: "#tabela-execucoes", rota: "varreduras",
      texto: "Aqui ficam os pedidos. Quem tem o papel aprovador aprova ou recusa, com justificativa. O operador inicia, e quem controla pode pausar, retomar ou parar." },
    { titulo: "Achados", alvo: ".filtros", rota: "achados",
      texto: "O que a varredura encontrou, com severidade. Mudar o status (aceito, corrigido, falso positivo) pede justificativa. Leia as limitações de cada achado: pode ser falso positivo." },
    { titulo: "Relatórios", alvo: "#s-relatorios .botoes", rota: "relatorios",
      texto: "Exporta o projeto em JSON ou os achados em CSV. O arquivo é montado aqui mesmo; nada é enviado para fora." },
    { titulo: "Integrações", alvo: "#grade-integracoes", rota: "integracoes",
      texto: "Cada ferramenta, se está ligada e, se não estiver, o motivo." },
    { titulo: "Auditoria", alvo: "#b-verificar-auditoria", rota: "auditoria",
      texto: "Tudo o que acontece fica registrado, encadeado por hash. “Verificar a cadeia” mostra se alguém mexeu no registro." },
    { titulo: "Desligar o app", alvo: "#b-desligar", rota: "visao-geral",
      texto: "Fechar a janela não desliga o app. Este botão desliga de verdade: varredura em andamento é interrompida, e ao abrir de novo o app pergunta se você quer continuar." },
    { titulo: "Pronto", alvo: "#b-guia", rota: "visao-geral",
      texto: "Este botão abre o guia de novo quando quiser. Configurações tem o seu segundo fator (código do celular) e, para o admin, os usuários e os papéis (admin, aprovador, operador, leitor)." },
  ];
  let guiaPasso = 0;
  function guiaLimparDestaque() { for (const x of $$(".guia-alvo")) x.classList.remove("guia-alvo"); }
  function guiaDesenhar() {
    const p = GUIA[guiaPasso];
    if (location.hash !== `#${p.rota}`) location.hash = p.rota;
    guiaLimparDestaque();
    $("#guia-contagem").textContent = `Passo ${guiaPasso + 1} de ${GUIA.length}`;
    $("#guia-titulo").textContent = p.titulo;
    $("#guia-texto").textContent = p.texto;
    $("#guia-voltar").disabled = guiaPasso === 0;
    $("#guia-proximo").textContent = guiaPasso === GUIA.length - 1 ? "Concluir" : "Próximo";
    const deste = guiaPasso;
    setTimeout(() => {  // depois da troca de seção (que volta ao topo e põe o foco no conteúdo)
      if (deste !== guiaPasso || $("#guia").hidden) return;  // cliques rápidos: só o passo atual destaca
      guiaLimparDestaque();
      const alvo = p.alvo && $(p.alvo);
      if (alvo && alvo.offsetParent !== null) {
        alvo.classList.add("guia-alvo");
        alvo.scrollIntoView({ block: "center", behavior: "auto" });
      }
      $("#guia").focus({ preventScroll: true });
    }, 60);
  }
  function abrirGuia() {
    guiaPasso = 0;
    $("#guia").hidden = false;
    guiaDesenhar();
  }
  async function fecharGuia() {
    $("#guia").hidden = true;
    guiaLimparDestaque();
    if (E.eu && !E.eu.guia_visto) {
      try { await api("POST", "/api/eu/guia", {}); E.eu.guia_visto = true; } catch (e) { /* aparece de novo no próximo acesso */ }
    }
  }
  function guiaNoPrimeiroAcesso() {
    if (!E.eu || E.eu.guia_visto) return;
    const pergunta = $("#d-interrompidas");
    if (pergunta.open) pergunta.addEventListener("close", abrirGuia, { once: true });
    else abrirGuia();
  }
  $("#b-guia").addEventListener("click", abrirGuia);
  $("#guia-voltar").addEventListener("click", () => { guiaPasso = Math.max(0, guiaPasso - 1); guiaDesenhar(); });
  $("#guia-proximo").addEventListener("click", () => {
    if (guiaPasso === GUIA.length - 1) { fecharGuia(); return; }
    guiaPasso += 1;
    guiaDesenhar();
  });
  $("#guia-pular").addEventListener("click", fecharGuia);
  $("#guia").addEventListener("keydown", (ev) => { if (ev.key === "Escape") fecharGuia(); });
  $("#b-decidir-depois").addEventListener("click", () => $("#d-interrompidas").close());

  $("#b-desligar").addEventListener("click", async () => {
    let p;
    try { p = await api("GET", "/api/execucoes/pendentes"); } catch (e) { avisar("#msg-execucoes", `Não deu para conferir: ${e.message}.`); return; }
    const n = p.rodando.length;
    $("#d-desligar-texto").textContent = n
      ? `Desligar agora vai interromper ${n === 1 ? "esta execução" : `estas ${n} execuções`}. ` +
        "O que já foi feito fica gravado; quando abrir de novo, o app vai perguntar se deseja continuar."
      : "Nenhuma execução está rodando. O servidor local vai parar; para abrir de novo, use o atalho SentinelScope.";
    $("#d-desligar-lista").replaceChildren(...p.rodando.map((x) => el("li", { text: descrever(x) })));
    $("#b-desligar-sim").textContent = n ? "Desligar mesmo assim" : "Desligar";
    $("#b-desligar-sim").disabled = false;
    avisar("#msg-desligar", "", true);
    $("#d-desligar").showModal();
  });
  $("#b-desligar-nao").addEventListener("click", () => $("#d-desligar").close());
  $("#b-desligar-sim").addEventListener("click", async () => {
    $("#b-desligar-sim").disabled = true;
    avisar("#msg-desligar", "Desligando: esperando as execuções pararem…", true);
    try {
      const r = await api("POST", "/api/desligar", {});
      clearInterval(acompanhar);
      E.token = ""; E.eu = null;
      sessionStorage.removeItem("sentinelscope.token");
      $("#d-desligar").close();
      $("#app").hidden = true;
      $("#tela-entrada").hidden = true;
      $("#tela-desligado").hidden = false;
      if (r.interrompidas.length) {
        $("#desligado-texto").textContent = `O servidor local parou e interrompeu a(s) execução(ões) ${r.interrompidas.map((i) => "#" + i).join(", ")}. ` +
          "Pode fechar esta janela. Ao abrir de novo pelo atalho SentinelScope, o app pergunta se deseja continuar.";
      }
      $("#t-desligado").focus();
    } catch (e) {
      $("#b-desligar-sim").disabled = false;
      avisar("#msg-desligar", `Não desligou: ${e.message}.`);
    }
  });

  async function recarregarExecucoes() {
    if (!E.pid) return;
    const pid = E.pid;
    const exs = await api("GET", `/api/projetos/${pid}/execucoes`);
    const ach = await api("GET", `/api/projetos/${pid}/achados`);
    if (pid !== E.pid) return; // trocou de projeto no meio
    E.execucoes = exs;
    E.achados = ach;
    desenharProjeto();
    await atividades();
  }
  $("#b-atualizar-execucoes").addEventListener("click", () => recarregarExecucoes().catch((e) => avisar("#msg-execucoes", e.message)));
  let rodavaAntes = false;
  function acompanharExecucoes() {
    const rodando = !!E.eu && E.execucoes.some((x) => RODANDO.has(x.estado));
    // mais uma volta depois de terminar, para trazer o resumo e os achados finais
    if (rodando || rodavaAntes) recarregarExecucoes().catch(() => {});
    rodavaAntes = rodando;
  }

  // ------------------------------------------------------------------ achados
  function filtrosAchados() {
    const atual = $("#f-ativo").value;
    const ativos = [...new Set(E.achados.map((a) => a.ativo))].sort();
    $("#f-ativo").replaceChildren(el("option", { value: "", text: "Todos" }),
      ...ativos.map((a) => el("option", { value: a, text: a, selected: a === atual })));
  }
  for (const s of ["#f-sev", "#f-ativo", "#f-status"]) $(s).addEventListener("change", () => tabelaAchados());
  function tabelaAchados() {
    const fs = $("#f-sev").value, fa = $("#f-ativo").value, ft = $("#f-status").value;
    const lista = E.achados.filter((a) => (!fs || a.severidade === fs) && (!fa || a.ativo === fa) && (!ft || a.status === ft))
      .sort((a, b) => ORDEM_SEV[a.severidade] - ORDEM_SEV[b.severidade] || a.id - b.id);
    $("#tabela-achados").replaceChildren(...(lista.length ? lista.map((a) => {
      const tr = el("tr", { class: "clicavel", tabindex: "0" }, el("td", {}, selo(a.severidade)),
        el("td", { text: `#${a.id} ${a.titulo}` }), el("td", { class: "mono", text: a.ativo }),
        el("td", { class: "mono", text: a.regra_id }), el("td", {}, el("span", { class: "estado", text: ROT_STATUS[a.status] })));
      const abrir = () => detalhe(a);
      tr.addEventListener("click", abrir);
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); abrir(); } });
      return tr;
    }) : [el("tr", {}, el("td", { colspan: "5",
      text: E.achados.length ? "Nenhum achado com esses filtros." : "Nenhum achado ainda: rode uma varredura." }))]));
  }
  const MARCA = /(\[[A-Z ]*REDIGIDO\])/;
  function evidenciaComMarcas(conteudo) {
    const pre = el("pre", { class: "evidencia" });
    conteudo.split(MARCA).forEach((parte) =>
      pre.append(/^\[[A-Z ]*REDIGIDO\]$/.test(parte) ? el("span", { class: "redigido", text: parte }) : texto(parte)));
    return pre;
  }
  async function detalhe(a) {
    const caixa = $("#detalhe-achado");
    const status = el("select", { id: "d-status" }, ...Object.entries(ROT_STATUS).map(([v, r]) =>
      el("option", { value: v, text: r, selected: v === a.status })));
    const just = el("input", { id: "d-just", autocomplete: "off" });
    const msg = el("p", { class: "mensagem", role: "status" });
    const salvar = el("button", { type: "button", text: "Salvar status" });
    salvar.addEventListener("click", async () => {
      try {
        const novo = await api("POST", `/api/achados/${a.id}/status`, { status: status.value, justificativa: just.value });
        Object.assign(a, novo);
        avisar(msg, `Status alterado para “${ROT_STATUS[a.status]}” (registrado na auditoria).`, true);
        tabelaAchados(); grafico(); cartoes(); quadro(); relatorio();
      } catch (e) { avisar(msg, `Recusado: ${e.message}.`); }
    });
    const dl = el("dl", { class: "detalhe" });
    for (const [r, v] of [["Severidade", selo(a.severidade)], ["Confiança", a.confianca], ["Ativo", a.ativo],
      ["Local", a.local], ["Regra", a.regra_id], ["Descrição", a.descricao], ["Impacto", a.impacto],
      ["Recomendação", a.recomendacao], ["Limitações", a.limitacoes], ["Justificativa do status", a.status_justificativa || "—"]]) {
      dl.append(el("dt", { text: r }), el("dd", {}, typeof v === "string" ? texto(v) : v));
    }
    const evid = el("div", {}, el("p", { class: "ajuda", text: "Carregando a evidência…" }));
    const podeDecidir = tem("aprovador") || tem("operador");
    caixa.replaceChildren(el("h2", { text: `#${a.id} ${a.titulo}` }), dl, el("h3", { text: "Evidência (redigida)" }), evid,
      el("div", { class: "aviso", text: "Possível falso positivo: confira a evidência e as limitações antes de priorizar." }),
      ...(podeDecidir ? [el("div", { class: "campos" }, el("div", {}, el("label", { for: "d-status", text: "Status" }), status),
        el("div", {}, el("label", { for: "d-just", text: "Justificativa (obrigatória)" }), just)),
      el("div", { class: "botoes" }, salvar), msg] : []));
    caixa.hidden = false;
    caixa.focus();
    try {
      const lista = await api("GET", `/api/achados/${a.id}/evidencias`);
      evid.replaceChildren(...(lista.length ? lista.map((e) => el("div", {}, evidenciaComMarcas(e.conteudo_redigido),
        el("p", { class: "ajuda", text: `sha256 ${e.sha256.slice(0, 16)}… · retida até ${hora(e.reter_ate)}` })))
        : [el("p", { text: "Sem evidência gravada." })]));
    } catch (e) { evid.replaceChildren(el("p", { class: "mensagem erro", text: e.message })); }
  }

  // ------------------------------------------------------------------ evidências, remediação, relatórios, integrações, auditoria
  const MAX_EVIDENCIAS = 30;
  async function evidencias() {
    const caixa = $("#lista-evidencias");
    if (!E.achados.length) {
      caixa.replaceChildren(el("div", { class: "painel" }, el("p", { text: "Nenhuma evidência: o projeto ainda não tem achados." })));
      return;
    }
    const lista = [...E.achados].sort((a, b) => ORDEM_SEV[a.severidade] - ORDEM_SEV[b.severidade] || a.id - b.id)
      .slice(0, MAX_EVIDENCIAS);
    const blocos = await Promise.all(lista.map(async (a) => {
      const evs = await api("GET", `/api/achados/${a.id}/evidencias`).catch(() => []);
      return el("div", { class: "painel" }, el("h3", {}, selo(a.severidade), texto(` #${a.id} ${a.titulo}`)),
        el("p", { class: "ajuda", text: `${a.local} · ${ROT_STATUS[a.status]}` }),
        ...(evs.length ? evs.map((e) => evidenciaComMarcas(e.conteudo_redigido)) : [el("p", { text: "Sem evidência gravada." })]));
    }));
    if (E.achados.length > MAX_EVIDENCIAS) {
      blocos.push(el("p", { class: "ajuda",
        text: `Mostrando ${MAX_EVIDENCIAS} de ${E.achados.length} achados (os mais graves primeiro). Os demais estão em Achados.` }));
    }
    caixa.replaceChildren(...blocos);
  }
  function quadro() {
    const colunas = [["aberto", "A corrigir"], ["aceito", "Risco aceito"], ["corrigido", "Corrigido (revalidar)"]];
    $("#quadro").replaceChildren(...colunas.map(([st, titulo]) => {
      const doStatus = E.achados.filter((a) => a.status === st).sort((a, b) => ORDEM_SEV[a.severidade] - ORDEM_SEV[b.severidade]);
      return el("div", { class: "coluna-quadro" }, el("h3", { text: `${titulo} (${doStatus.length})` }), ...doStatus.map((a) => {
        const t = el("div", { class: "tarefa" }, el("div", {}, selo(a.severidade)), el("strong", { text: a.titulo }),
          el("div", { class: "ajuda", text: a.local }), el("div", { class: "ajuda", text: a.recomendacao }));
        if (st === "corrigido" && /^https?:\/\//.test(a.local) && tem("operador")) {
          const b = el("button", { type: "button", text: "Revalidar (passivo)" });
          b.addEventListener("click", () => {
            $("#w-alvos").value = a.local;
            passo = 1;
            atualizarPassos();
            location.hash = "#varreduras";
            avisar("#msg-assistente", "Endereço do achado preenchido: confira no escopo e siga os passos.", true);
          });
          t.append(el("div", { class: "botoes" }, b));
        }
        return t;
      }));
    }));
  }
  function relatorio() {
    const conta = (sev, st) => String(E.achados.filter((a) => a.severidade === sev && a.status === st).length);
    $("#tabela-relatorio").replaceChildren(...SEV.map(([id]) => el("tr", {}, el("td", {}, selo(id)),
      ...["aberto", "aceito", "corrigido", "falso_positivo"].map((st) => el("td", { class: "num", text: conta(id, st) })))));
  }
  const nomeDeArquivo = (nome) => nome.normalize("NFD").replace(/[^\w-]+/g, "-").replace(/-+/g, "-").toLowerCase();
  function baixar(conteudo, tipo, arquivo) {
    const url = URL.createObjectURL(new Blob([conteudo], { type: tipo }));
    const a = el("a", { href: url, download: arquivo });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  // uma célula que começa com = + - @ vira fórmula quando a planilha abre o CSV, e o título vem do alvo avaliado
  const celula = (c) => `"${String(c).replace(/^(?=[=+\-@\t\r])/, "'").replace(/"/g, '""')}"`;
  $("#gerar-relatorio").addEventListener("click", async (ev) => {
    if (!E.projeto) { avisar("#msg-relatorio", "Escolha um projeto primeiro."); return; }
    const b = ev.currentTarget, p = E.projeto;
    b.disabled = true;
    try {
      const r = await api("POST", `/api/projetos/${p.id}/relatorio`, {});
      baixar(r.html, "text/html", `relatorio-${nomeDeArquivo(p.nome)}-${r.gerado_em.slice(0, 10)}.html`);
      avisar("#msg-relatorio", `Relatório gerado. Impressão digital (SHA-256), que também ficou na auditoria: ${r.sha256}`, true);
    } catch (e) { avisar("#msg-relatorio", e.message); } finally { b.disabled = false; }
  });
  for (const b of $$("[data-exportar]")) {
    b.addEventListener("click", () => {
      if (!E.projeto) { avisar("#msg-relatorio", "Escolha um projeto primeiro."); return; }
      const formato = b.dataset.exportar;
      const p = E.projeto;
      const conteudo = formato === "json"
        ? JSON.stringify({
          gerado_em: new Date().toISOString(), gerado_por: E.eu.nome,
          projeto: { nome: p.nome, responsavel: p.responsavel, autorizacao_ref: p.autorizacao_ref, inicio: p.inicio,
            fim: p.fim, objetivo: p.objetivo },
          escopo: E.escopo,
          execucoes: E.execucoes.map((x) => ({ id: x.id, estado: x.estado, solicitada_em: x.solicitada_em,
            iniciada_em: x.iniciada_em, terminada_em: x.terminada_em, alvos: json(x.alvos_json, []), resumo: json(x.resumo_json, {}) })),
          achados: E.achados,
        }, null, 2)
        : ["id;severidade;confianca;titulo;ativo;local;regra;status;recomendacao"].concat(E.achados.map((a) =>
          [a.id, ROT_SEV[a.severidade], a.confianca, a.titulo, a.ativo, a.local, a.regra_id, ROT_STATUS[a.status], a.recomendacao]
            .map(celula).join(";"))).join("\n");
      baixar(conteudo, formato === "json" ? "application/json" : "text/csv", `sentinelscope-${nomeDeArquivo(p.nome)}.${formato}`);
      avisar("#msg-relatorio", `Arquivo ${formato.toUpperCase()} gerado.`, true);
    });
  }
  function integracoes() {
    $("#grade-integracoes").replaceChildren(...E.ferramentas.map((f) => el("div", { class: "painel" },
      el("div", { class: "cabecalho" }, el("h3", { text: f.nome }),
        el("span", { class: `estado ${f.ligada ? "ok" : "desligada"}`, text: f.ligada ? "Ligada" : "Desligada" })),
      el("p", { class: "ajuda", text: `${f.finalidade} · risco ${f.risco}${f.tipo === "codigo" ? " · roda numa pasta local, sem rede" : ""}` }),
      el("p", { text: f.motivo_desligada || (f.ligada && f.versao ? `Executável conferido pela impressão digital (sha256), versão ${f.versao}.` : "—") }))));
  }
  async function auditoria() {
    const q = $("#aud-projeto").checked && E.pid ? `?projeto=${E.pid}&limite=200` : "?limite=200";
    try {
      const lista = await api("GET", `/api/auditoria${q}`);
      $("#tabela-auditoria").replaceChildren(...lista.map((a) => {
        const det = json(a.detalhes_json, {});
        const resumo = det.motivo || det.alvo || det.nome || (det.execucao_id != null ? `execução #${det.execucao_id}` : "");
        return el("tr", {}, el("td", { class: "num", text: String(a.seq) }), el("td", { class: "mono", text: hora(a.horario) }),
          el("td", { text: a.usuario }), el("td", { class: "mono", text: a.acao }),
          el("td", {}, el("span", { class: `estado ${a.resultado === "ok" ? "ok" : "bloqueado"}`, text: a.resultado })),
          el("td", { text: String(resumo) }), el("td", { class: "mono", text: a.hash.slice(0, 12) }));
      }));
    } catch (e) { $("#tabela-auditoria").replaceChildren(el("tr", {}, el("td", { colspan: "7", text: e.message }))); }
  }
  $("#aud-projeto").addEventListener("change", auditoria);
  $("#b-verificar-auditoria").addEventListener("click", async () => {
    const s = $("#estado-auditoria");
    try {
      const r = await api("GET", "/api/auditoria/verificar");
      s.className = `estado ${r.integra ? "ok" : "bloqueado"}`;
      s.textContent = r.integra ? `Cadeia íntegra (${r.total} eventos)` : `ALTERADA a partir do evento ${r.primeira_quebra}: ${r.motivo}`;
    } catch (e) { s.className = "estado bloqueado"; s.textContent = e.message; }
  });

  // ------------------------------------------------------------------ usuários (só admin)
  async function usuarios() {
    if (!tem("admin")) return;
    const lista = await api("GET", "/api/usuarios").catch(() => []);
    $("#tabela-usuarios").replaceChildren(...lista.map((u) => {
      const acao = el("td");
      if (u.ativo && u.nome !== E.eu.nome) {
        const b = el("button", { type: "button", class: "perigo", text: "Desativar" });
        b.addEventListener("click", async () => {
          if (b.dataset.confirmar !== "1") { b.dataset.confirmar = "1"; b.textContent = "Confirmar: o token deixa de valer"; return; }
          try {
            await api("POST", `/api/usuarios/${encodeURIComponent(u.nome)}/desativar`, {});
            await usuarios();
            avisar("#msg-usuario", `${u.nome} desativado.`, true);
          } catch (e) { avisar("#msg-usuario", `Recusado: ${e.message}.`); }
        });
        acao.append(b);
      } else acao.append(texto(u.nome === E.eu.nome ? "você" : "—"));
      if (u.ativo && u.segundo_fator && u.nome !== E.eu.nome) {
        const z = el("button", { type: "button", text: "Zerar 2º fator" });
        z.addEventListener("click", async () => {
          if (z.dataset.confirmar !== "1") { z.dataset.confirmar = "1"; z.textContent = "Confirmar: conferiu a identidade fora do app?"; return; }
          try {
            await api("POST", `/api/usuarios/${encodeURIComponent(u.nome)}/segundo-fator/zerar`, {});
            await usuarios();
            avisar("#msg-usuario", `Segundo fator de ${u.nome} zerado; as sessões caíram. No próximo acesso, só o token.`, true);
          } catch (e) { avisar("#msg-usuario", `Recusado: ${e.message}.`); }
        });
        acao.append(z);
      }
      return el("tr", {}, el("td", { class: "mono", text: u.nome }), el("td", { text: u.papeis.join(", ") }),
        el("td", {}, el("span", { class: `estado ${u.ativo ? "ok" : "bloqueado"}`, text: u.ativo ? "ativo" : "desativado" })),
        el("td", { text: u.segundo_fator ? "✓ ativo" : "—" }), acao);
    }));
  }
  $("#form-usuario").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const papeis = $$("#form-usuario input[name=papel]:checked").map((c) => c.value);
    const caixa = $("#token-usuario");
    try {
      const r = await api("POST", "/api/usuarios", { nome: $("#u-nome").value.trim(), papeis });
      caixa.textContent = r.token;
      caixa.hidden = false;
      avisar("#msg-usuario", `Usuário ${r.nome} criado. Entregue o token abaixo a essa pessoa: ele aparece só agora.`, true);
      $("#form-usuario").reset();
      await usuarios();
    } catch (e) {
      caixa.hidden = true;
      caixa.textContent = "";
      avisar("#msg-usuario", `Recusado: ${e.message}.`);
    }
  });

  // ------------------------------------------------------------------ segundo fator (sessão 02)
  const so6 = (t) => t.replace(/\D/g, "").slice(0, 6);
  let seqCampo = 0;
  function campo(rotulo, attrs = {}) {
    const id = `f-campo-${++seqCampo}`;
    const input = el("input", { id, autocomplete: "off", spellcheck: "false", ...attrs });
    return { caixa: el("div", {}, el("label", { for: id, text: rotulo }), input), input };
  }
  function botao(textoBotao, acao, classe) {
    const b = el("button", { type: "button", class: classe || false, text: textoBotao });
    b.addEventListener("click", acao);
    return b;
  }

  /** Os códigos de recuperação, uma vez. "Continuar" só depois de marcar que guardou. */
  function mostrarCodigos(caixa, codigos, continuar) {
    const msg = el("p", { class: "mensagem", role: "status" });
    const guardei = el("input", { type: "checkbox" });
    const seguir = botao("Continuar", continuar, "primario");
    seguir.disabled = true;
    guardei.addEventListener("change", () => { seguir.disabled = !guardei.checked; });
    const baixar = () => {
      const corpo = `SentinelScope — códigos de recuperação (cada um vale uma vez)\n\n${codigos.join("\n")}\n`;
      const url = URL.createObjectURL(new Blob([corpo], { type: "text/plain;charset=utf-8" }));
      el("a", { href: url, download: "sentinelscope-codigos-recuperacao.txt" }).click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    };
    caixa.replaceChildren(
      el("h3", { text: "Seus códigos de recuperação — aparecem só agora" }),
      el("p", { text: "Se perder o celular, entre com o token e um destes códigos no lugar do código do aplicativo. Cada um vale uma vez. Guarde fora do computador (papel ou gerenciador de senhas)." }),
      el("ol", { class: "codigos-recuperacao mono" }, ...codigos.map((c) => el("li", { text: c }))),
      el("div", { class: "botoes" }, botao("Copiar", () => copiar(codigos.join("\n"), msg)), botao("Baixar (.txt)", baixar)),
      el("label", { class: "opcao" }, guardei, texto(" Guardei os códigos em lugar seguro")),
      el("div", { class: "botoes" }, seguir), msg);
    guardei.focus();
  }

  /** QR code + código de 6 dígitos. `pedirCodigo` = troca de celular (o servidor pede um código válido antes). */
  function montarCadastro(caixa, { pedirCodigo = false, terminou, cancelar } = {}) {
    const msg = el("p", { class: "mensagem", role: "status" });
    const atual = pedirCodigo ? campo("Código atual do aplicativo (ou um código de recuperação)", { maxlength: "40", autocomplete: "one-time-code" }) : null;
    const extras = cancelar ? [botao("Cancelar", cancelar)] : [];
    const gerar = botao("Gerar o QR code", async () => {
      try {
        const cad = await api("POST", "/api/segundo-fator/iniciar", atual ? { codigo: atual.input.value.trim() } : {});
        const cod = campo("Código", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "6" });
        cod.input.addEventListener("input", () => { cod.input.value = so6(cod.input.value); });
        const form = el("form", { novalidate: true },
          el("ol", { class: "passos-fator" },
            el("li", {}, texto("No aplicativo autenticador do celular (Google Authenticator, Microsoft Authenticator, Authy…), toque em adicionar conta e em ler QR code, e aponte a câmera:"),
              el("img", { class: "qr-fator", src: cad.qr, alt: "QR code para configurar o aplicativo autenticador (SentinelScope)", width: "220", height: "220" })),
            el("li", {}, texto("Sem câmera? Escolha inserir chave de configuração: conta SentinelScope, chave baseada no tempo:"),
              el("pre", { class: "evidencia mono", text: cad.segredo.replace(/(.{4})/g, "$1 ").trim() })),
            el("li", { text: "Digite o código de 6 dígitos que aparecer no aplicativo e clique em Ativar. Em seguida aparecem os códigos de recuperação." })),
          cod.caixa, el("div", { class: "botoes" }, el("button", { type: "submit", class: "primario", text: "Ativar" }), ...extras), msg);
        form.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          try { terminou(await api("POST", "/api/segundo-fator/confirmar", { codigo: cod.input.value })); }
          catch (e) { avisar(msg, `Recusado: ${e.message}.`); }
        });
        caixa.replaceChildren(form);
        cod.input.focus();
      } catch (e) { avisar(msg, `Recusado: ${e.message}.`); }
    }, "primario");
    caixa.replaceChildren(...(atual ? [atual.caixa] : []), el("div", { class: "botoes" }, gerar, ...extras), msg);
  }

  /** Ativou ou trocou: a sessão antiga caiu; a nova vale a partir de agora. */
  function trocarSessao(r) {
    E.token = r.token_sessao;
    sessionStorage.setItem("sentinelscope.token", r.token_sessao);
  }

  function mostrarPendenciaFator() {
    $("#form-entrar").hidden = true;
    $("#form-primeiro").hidden = true;
    $("#painel-token").hidden = true;
    $("#painel-fator").hidden = false;
    $("#tela-entrada").hidden = false;
    $("#app").hidden = true;
    const caixa = $("#fator-obrigatorio");
    montarCadastro(caixa, {
      terminou: (r) => {
        trocarSessao(r);
        mostrarCodigos(caixa, r.codigos_recuperacao, async () => {
          try { await entrar(r.token_sessao); } catch (e) { mostrarEntrada(`Não entrou: ${e.message}.`); }
        });
      },
    });
  }
  $("#b-sair-fator").addEventListener("click", () => sair("Você saiu. O token não ficou guardado nesta janela."));

  /** Painel "Segundo fator" em Configurações (todo usuário). */
  async function fatorConta() {
    const caixa = $("#fator-conta");
    const sit = await api("GET", "/api/segundo-fator").catch(() => null);
    if (!sit) { caixa.replaceChildren(el("p", { class: "mensagem erro", text: "Não deu para ler a situação do segundo fator." })); return; }
    const voltar = () => fatorConta();
    const depoisDeAtivar = (r) => { trocarSessao(r); mostrarCodigos(caixa, r.codigos_recuperacao, voltar); };
    if (!sit.ativo) {
      caixa.replaceChildren(
        el("p", { class: "ajuda", text: "Além do token, pede um código de 6 dígitos do celular. Ao ativar, você recebe 10 códigos de recuperação para o caso de perder o celular." }),
        el("div", {}));
      montarCadastro(caixa.lastChild, { terminou: depoisDeAtivar });
      return;
    }
    const msg = el("p", { class: "mensagem", role: "status" });
    const pouco = sit.codigos_restantes <= 2;
    const area = el("div", {});
    const pedirCodigoE = (rotuloBotao, rotuloCampo, enviar) => () => {
      const c = campo(rotuloCampo, { maxlength: "40", autocomplete: "one-time-code" });
      const form = el("form", { novalidate: true }, c.caixa,
        el("div", { class: "botoes" }, el("button", { type: "submit", class: "primario", text: rotuloBotao }), botao("Cancelar", voltar)), msg);
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        try { await enviar(c.input.value.trim()); } catch (e) { avisar(msg, `Recusado: ${e.message}.`); }
      });
      area.replaceChildren(form);
      c.input.focus();
    };
    const botoes = el("div", { class: "botoes" },
      botao("Gerar novos códigos de recuperação", pedirCodigoE("Gerar", "Código do aplicativo (os códigos antigos deixam de valer)", async (codigo) => {
        const r = await api("POST", "/api/segundo-fator/codigos", { codigo });
        mostrarCodigos(caixa, r.codigos_recuperacao, voltar);
      })),
      botao("Trocar de celular", () => montarCadastro(area, { pedirCodigo: true, terminou: depoisDeAtivar, cancelar: voltar })));
    if (!sit.obrigatorio) {
      botoes.append(botao("Desativar", pedirCodigoE("Desativar", "Código do aplicativo para desativar", async (codigo) => {
        await api("POST", "/api/segundo-fator/desativar", { codigo });
        await fatorConta();
      })));
    }
    caixa.replaceChildren(
      el("p", {}, el("span", { class: "estado ok", text: "✓ ativo" }), texto(sit.obrigatorio ? " Obrigatório para o papel admin." : "")),
      el("p", { class: pouco ? "mensagem erro" : "ajuda", text: `${pouco ? "⚠ " : ""}Códigos de recuperação restantes: ${sit.codigos_restantes} de 10` }),
      botoes, area, msg);
  }

  // ------------------------------------------------------------------ início
  atualizarPassos();
  (async () => {
    try { E.saude = await api("GET", "/api/saude"); } catch (e) { E.saude = null; }
    if (!E.saude) {
      mostrarEntrada("A API local não respondeu. Abra o SentinelScope pelo atalho (ou python -m sentinelscope app).");
      return;
    }
    if (E.token) {
      try { await entrar(E.token); return; } catch (e) { sessionStorage.removeItem("sentinelscope.token"); }
    }
    mostrarEntrada();
  })();
})();
