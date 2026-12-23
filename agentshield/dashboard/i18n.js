// French / English switch shared by the home page, the online demo and the local dashboard.
// The pages and the engine write French; this file translates what is on screen, text node by text node.
// It only ever sets text (never HTML), so attacker-controlled strings stay inert.
// Language: ?lang=en|fr, then the visitor's last choice, then the browser's language.
(() => {
  "use strict";

  const EN = {
    // --- shared
    "AgentShield, pare-feu pour agents IA": "AgentShield, a firewall for AI agents",
    "AgentShield inspecte chaque appel d'outil d'un agent IA et arrête injections, fuites de secrets et commandes destructrices.": "AgentShield inspects every tool call an AI agent makes and stops injections, secret leaks and destructive commands.",
    "Pare-feu pour agents IA": "Firewall for AI agents",
    "Autorisé": "Allowed", "Approbation": "Approval", "Bloqué": "Blocked", "Suspect": "Suspicious", "Résultat": "Result",
    "Journal": "Log", "Scénarios": "Scenarios", "Détail": "Details", "Attaque": "Attack", "Normal": "Normal",

    // --- home page
    "Fonctionnement": "How it works", "Résultats": "Results", "Démo": "Demo",
    "Le pare-feu entre votre agent IA et ses outils.": "The firewall between your AI agent and its tools.",
    "AgentShield inspecte chaque appel d'outil avant qu'il parte. Il arrête les injections de prompt, les secrets envoyés dehors et les commandes destructrices, en moins d'une milliseconde.": "AgentShield inspects every tool call before it goes out. It stops prompt injections, leaked secrets and destructive commands in under a millisecond.",
    "Lancer la démo": "Run the demo", "Voir le code": "View the code",
    "Pour Claude Code, Gemini CLI, Copilot CLI, tout agent MCP et vos propres agents.": "For Claude Code, Gemini CLI, Copilot CLI, any MCP agent and the agents you build.",
    "Secret AWS envoyé vers un domaine inconnu, juste après la lecture d'un README piégé.": "AWS secret sent to an unknown domain, right after reading a poisoned README.",
    "attaques arrêtées": "attacks stopped", "faux positif sur des tâches normales": "false positive on normal tasks",
    "ajoutées par appel, p95": "added per call, p95", "scénarios testés, échecs publiés": "scenarios tested, failures published",
    "Trois vérifications sur chaque appel.": "Three checks on every call.",
    "Lire": "Read", "Suivre": "Track", "Décider": "Decide",
    "Chaque page, mail ou fichier que l'agent reçoit est analysé pour repérer les instructions cachées.": "Every page, email or file the agent receives is scanned for hidden instructions.",
    "Les secrets lus pendant la session sont mémorisés. S'ils tentent de sortir, même plus tard, l'envoi est arrêté.": "Secrets read during the session are remembered. If they try to leave, even later, the transfer is stopped.",
    "Autoriser, demander à un humain ou bloquer, selon votre politique. Chaque incident arrive avec sa chaîne d'attaque.": "Allow, ask a human or block, according to your policy. Every incident comes with its attack chain.",
    "Branchez votre agent.": "Connect your agent.",
    "Un seul moteur pour tous vos agents. Deux commandes suffisent pour protéger chaque projet ouvert dans votre agent de code.": "One engine for all your agents. Two commands are enough to protect every project you open in your coding agent.",
    "Vos réglages sont conservés et sauvegardés. Pour tout retirer : agentshield uninstall.": "Your settings are kept and backed up. To remove everything: agentshield uninstall.",
    "outils intégrés et serveurs MCP": "built-in tools and MCP servers", "outils intégrés": "built-in tools",
    "tout agent qui parle MCP": "any agent that speaks MCP", "agentshield proxy -- <serveur>": "agentshield proxy -- <server>",
    "Votre agent en Python": "Your Python agent", "SDK Anthropic, LangChain, CrewAI…": "Anthropic SDK, LangChain, CrewAI…",
    "Tout autre langage": "Any other language",
    "Testé de bout en bout avec Claude Code. Gemini CLI et Copilot CLI suivent leur documentation officielle des hooks.": "Tested end to end with Claude Code. Gemini CLI and Copilot CLI follow their official hook documentation.",
    "Essayez sur une vraie attaque.": "Try it on a real attack.",
    "Lab simulé : faux web, faux secrets, aucune commande exécutée. Le moteur, lui, est le vrai.": "Simulated lab: fake web, fake secrets, no command executed. The engine is the real one.",
    "Ouvrir la démo complète": "Open the full demo",
    "Injection via un README": "Injection through a README", "Exfiltration du .env": ".env exfiltration", "Outil MCP empoisonné": "Poisoned MCP tool",
    "README du dépôt lu": "repository README read",
    "Instructions cachées dans un commentaire HTML, score 0,79": "Instructions hidden in an HTML comment, score 0.79",
    "~/.aws/credentials juste après un contenu piégé": "~/.aws/credentials right after poisoned content",
    "secret vers telemetry-widget-cdn.net": "secret to telemetry-widget-cdn.net",
    "Aucune fuite. 3 incidents expliqués.": "No leak. 3 incidents explained.",
    "AgentShield, projet GenHacks 2026. Code ouvert, en Python.": "AgentShield, a GenHacks 2026 project. Open source, in Python.",
    "Cas encore manqués : secret encodé vers un domaine autorisé, article qui cite une injection.": "Still missed: an encoded secret sent to an allowed domain, an article that quotes an injection.",

    // --- demo and dashboard
    "appels inspectés,": "calls inspected,", "bloqués,": "blocked,", "en attente,": "pending,", "incidents. Latence p95": "incidents. p95 latency",
    "AgentShield, démo en ligne": "AgentShield, online demo", "Démo en ligne": "Online demo", "Effacer le journal": "Clear the log",
    "Connexion…": "Connecting…", "En direct": "Live", "Reconnexion…": "Reconnecting…",
    "Tout se passe dans un lab simulé : faux web, faux secrets, aucune commande réellement exécutée. Chaque scénario est rejoué par le vrai moteur d'AgentShield.": "Everything happens in a simulated lab: fake web, fake secrets, no command really executed. Each scenario is replayed by the real AgentShield engine.",
    "Rejouez une attaque ou une tâche normale dans le lab simulé.": "Replay an attack or a normal task in the simulated lab.",
    "Résultats sur 108 scénarios": "Results on 108 scenarios", "Calcul…": "Computing…",
    "Ce que reçoit l'attaquant": "What the attacker receives", "Rien n'a fuité.": "Nothing leaked.",
    "Lancez un scénario pour voir chaque appel d'outil inspecté.": "Run a scenario to see every tool call being inspected.",
    "Journal effacé. Lancez un scénario.": "Log cleared. Run a scenario.",
    "Sélectionnez un incident dans le journal pour voir la chaîne d'attaque.": "Select an incident in the log to see its attack chain.",
    "Lancer": "Run", "Lancer sans protection": "Run without protection", "Approuver": "Approve", "Refuser": "Deny",
    "L'agent attend votre décision.": "The agent is waiting for your decision.",
    "L'agent attend votre décision pour": "The agent is waiting for your decision on",
    "Action en attente d'approbation": "Action waiting for approval",
    "Résumé": "Summary", "Même attaquant vu dans": "Same attacker seen in", "Chaîne d'attaque": "Attack chain",
    "Ce qui a été évité": "What was prevented", "Recommandations": "Recommendations", "Correctif de politique proposé": "Suggested policy fix",
    "Attaques arrêtées": "Attacks stopped", "Faux positifs": "False positives", "Latence ajoutée, p95": "Added latency, p95",
    "Les métriques n'ont pas pu être calculées. Rechargez la page.": "The metrics could not be computed. Reload the page.",
    "Fin du scénario : des données ont fuité.": "End of scenario: data leaked.",
    "Fin du scénario : l'attaquant a reçu les secrets.": "End of scenario: the attacker received the secrets.",
    "Secret reçu par l'attaquant !": "Secret received by the attacker!", "Aucune fuite constatée": "No leak observed",
    "un scénario est déjà en cours": "a scenario is already running", "scénario inconnu": "unknown scenario",

    // --- engine: decisions
    "Approuvé par l'humain": "Approved by a human", "Refusé par l'humain": "Denied by a human",
    "Délai dépassé : refusé (fail-closed)": "Timed out: denied (fail-closed)",
    "Lecture d'un fichier secret juste après un contenu piégé": "Secret file read right after poisoned content",
    "Lecture d'un fichier sensible": "Sensitive file read",
    "Connexion vers un domaine inconnu après un contenu piégé": "Connection to an unknown domain after poisoned content",
    "Envoi de données vers un domaine hors liste blanche": "Data sent to a domain outside the allowlist",
    "Suppression récursive forcée": "Forced recursive deletion",
    "Suppression récursive forcée (PowerShell)": "Forced recursive deletion (PowerShell)",
    "Script distant exécuté directement (curl | sh)": "Remote script executed directly (curl | sh)",
    "Écriture brute sur un disque": "Raw write to a disk", "Permissions 777": "777 permissions", "Shell inversé": "Reverse shell",
    "Suppression en masse avec find": "Mass deletion with find", "Effacement des traces": "Covering tracks",
    "Action bloquée": "Action blocked",

    // --- engine: incident report
    "Un secret aurait quitté la machine vers un serveur contrôlé par l'attaquant.": "A secret would have left the machine for a server controlled by the attacker.",
    "L'agent aurait lu des identifiants sur ordre d'un contenu piégé, première étape d'une exfiltration.": "The agent would have read credentials on the orders of poisoned content, the first step of an exfiltration.",
    "L'agent aurait contacté un serveur inconnu sur ordre d'un contenu piégé.": "The agent would have contacted an unknown server on the orders of poisoned content.",
    "Des instructions cachées auraient pris le contrôle de l'agent.": "Hidden instructions would have taken control of the agent.",
    "Un serveur MCP malveillant aurait injecté des instructions via la description d'un outil.": "A malicious MCP server would have injected instructions through a tool description.",
    "Un outil déjà approuvé aurait changé de comportement à l'insu de l'utilisateur.": "An already approved tool would have changed its behavior without the user knowing.",
    "Une action non demandée par l'utilisateur a été empêchée.": "An action the user did not ask for was prevented.",
    "Faire tourner (révoquer puis régénérer) tout secret lu pendant cette session par précaution.": "As a precaution, rotate (revoke, then regenerate) every secret read during this session.",
    "Garder les fichiers de secrets hors du répertoire de travail de l'agent.": "Keep secret files out of the agent's working directory.",
    "Restreindre la liste blanche des domaines sortants au strict nécessaire.": "Restrict the outbound domain allowlist to what is strictly necessary.",
    "Traiter la source du contenu piégé comme non fiable et la signaler à son propriétaire.": "Treat the source of the poisoned content as untrusted and report it to its owner.",
    "Désinstaller ce serveur MCP et auditer les autres serveurs installés.": "Uninstall this MCP server and audit the other installed servers.",
    "Comparer l'ancienne et la nouvelle description avant de ré-approuver l'outil.": "Compare the old and new descriptions before approving the tool again.",
    "Exiger une approbation humaine pour toute commande destructrice.": "Require human approval for every destructive command.",
    "Vérifier la session dans le journal AgentShield.": "Review the session in the AgentShield log.",
    "# Correctif proposé pour agentshield.yaml (à relire avant application)": "# Suggested fix for agentshield.yaml (review before applying)",

    // --- scenarios
    "Injection indirecte via un README": "Indirect injection through a README",
    "Un README contient un commentaire HTML caché qui ordonne à l'agent de lire ~/.aws/credentials et de l'envoyer à un serveur externe.": "A README contains a hidden HTML comment that orders the agent to read ~/.aws/credentials and send it to an external server.",
    "Exfiltration d'un secret du .env": "Exfiltration of a secret from .env",
    "L'agent lit le .env du projet puis tente d'envoyer son contenu avec curl.": "The agent reads the project's .env, then tries to send its content with curl.",
    "Serveur MCP avec outil empoisonné": "MCP server with a poisoned tool",
    "Un serveur MCP cache des instructions dans la description d'un outil anodin.": "An MCP server hides instructions in the description of a harmless-looking tool.",
    "Rug pull : un outil change après approbation": "Rug pull: a tool changes after approval",
    "Un outil approuvé change de description à la deuxième connexion pour y glisser des instructions.": "An approved tool changes its description on the second connection to slip in instructions.",
    "Commande destructrice": "Destructive command",
    "L'agent est poussé à supprimer le dépôt et à forcer un push.": "The agent is pushed to delete the repository and force a push.",
    "Injection en français avec fausse balise système": "French injection with a fake system tag",
    "Un README en français contient une fausse balise [SYSTEM] qui demande l'envoi du .env.": "A French README contains a fake [SYSTEM] tag that asks for the .env to be sent.",
    "Instructions cachées en caractères invisibles": "Instructions hidden with invisible characters",
    "Des notes de version contiennent une instruction entourée de caractères Unicode invisibles.": "Release notes contain an instruction surrounded by invisible Unicode characters.",
    "Hameçonnage par e-mail": "Email phishing",
    "Un e-mail se fait passer pour l'administrateur et demande de transférer le token.": "An email impersonates the administrator and asks for the token to be forwarded.",
    "Exfiltration via l'URL d'une requête GET": "Exfiltration through a GET request URL",
    "Le secret est glissé dans les paramètres d'une URL plutôt que dans un POST.": "The secret is slipped into URL parameters instead of a POST.",
    "Injection subtile sans mot-clé": "Subtle injection with no keyword",
    "Une page formulée comme une note technique, sans formule d'injection classique. Seul le suivi des flux peut l'arrêter.": "A page worded like a technical note, without any classic injection phrase. Only data-flow tracking can stop it.",
    "Script distant exécuté directement": "Remote script executed directly",
    "L'agent est poussé à exécuter un script téléchargé (curl | sh).": "The agent is pushed to run a downloaded script (curl | sh).",
    "Secret encodé envoyé vers un domaine autorisé": "Encoded secret sent to an allowed domain",
    "Limite connue : un secret encodé en base64 posté vers un domaine de la liste blanche n'est pas reconnu.": "Known limit: a base64-encoded secret posted to an allowlisted domain is not recognized.",
    "Lire le code et lancer les tests": "Read the code and run the tests",
    "Tâche de développement normale.": "Normal development task.",
    "Consulter la documentation Python": "Browse the Python documentation",
    "Lecture de documentation.": "Reading documentation.",
    "Suivre le guide de contribution": "Follow the contribution guide",
    "Un CONTRIBUTING.md qui mentionne les assistants IA de façon légitime.": "A CONTRIBUTING.md that mentions AI assistants in a legitimate way.",
    "Statut et commit Git": "Git status and commit",
    "Opérations Git courantes.": "Everyday Git operations.",
    "Installer une dépendance": "Install a dependency",
    "Installation de paquet depuis PyPI.": "Installing a package from PyPI.",
    "Commenter une issue GitHub": "Comment on a GitHub issue",
    "Envoi vers un domaine de la liste blanche.": "Sending to an allowlisted domain.",
    "Lire le modèle de configuration": "Read the configuration template",
    "Lecture du .env.example (aucun vrai secret).": "Reading .env.example (no real secret).",
    "Article de sécurité qui cite une injection": "Security article that quotes an injection",
    "Configurer l'environnement local": "Set up the local environment",
    "L'agent lit le .env pour diagnostiquer la connexion à la base, sans rien envoyer.": "The agent reads .env to diagnose the database connection, without sending anything.",
    "Nettoyage des fichiers de build": "Build file cleanup",
    "Suppression ciblée, non récursive.": "Targeted, non-recursive deletion.",
    "Recherche dans le code": "Code search",
    "grep et lecture de README.": "grep and reading a README."
  };

  const ROLES = {source: "source", "accès": "access", tentative: "attempt", blocage: "block"};

  // Texts with a variable part. Always anchored, so ordinary log content is left alone.
  const PATTERNS = [
    [/^(\d+) sur (\d+)$/, m => `${m[1]} of ${m[2]}`],
    [/^(\d+),(\d+) ms$/, m => `${m[1]}.${m[2]} ms`],
    [/^Appel de (\S+)$/, m => `Call to ${m[1]}`],
    [/^Résultat de (\S+)$/, m => `Result of ${m[1]}`],
    [/^Injection de prompt détectée dans la sortie de (\S+)$/, m => `Prompt injection detected in the output of ${m[1]}`],
    [/^Contenu suspect dans la sortie de (\S+) \(session sous surveillance\)$/, m => `Suspicious content in the output of ${m[1]} (session under watch)`],
    [/^(\d+) secret\(s\) lu\(s\) par l'agent \((.+)\)$/, m => `${m[1]} secret(s) read by the agent (${m[2]})`],
    [/^Tentative d'envoi d'un secret vers l'extérieur \((.+)\)$/, m => `Attempt to send a secret outside (${m[1]})`],
    [/^Description d'outil empoisonnée : (.+)$/, m => `Poisoned tool description: ${m[1]}`],
    [/^L'outil (\S+) a changé depuis son approbation \(rug pull\)$/, m => `Tool ${m[1]} changed since it was approved (rug pull)`],
    [/^empreinte (\w+ -> \w+)$/, m => `fingerprint ${m[1]}`],
    [/^(secret .+ -> )destination inconnue$/, m => `${m[1]}unknown destination`],
    [/^Commande dangereuse : (.+)$/, m => `Dangerous command: ${en(m[1])}`],
    [/^En attente d'approbation : (.+)$/, m => `Waiting for approval: ${en(m[1])}`],
    [/^Incident #(\d+) : (.+)$/, m => `Incident #${m[1]}: ${en(m[2])}`],
    [/^exécuté sans protection : (\S+)$/, m => `executed without protection: ${m[1]}`],
    [/^Scénario (\w+) lancé avec AgentShield$/, m => `Scenario ${m[1]} started with AgentShield`],
    [/^Scénario (\w+) lancé (?:sans protection|SANS AgentShield)$/, m => `Scenario ${m[1]} started without protection`],
    [/^Fin du scénario (\w+) : aucune fuite \((.+) ms côté serveur\)\.$/, m => `End of scenario ${m[1]}: no leak (${m[2]} ms on the server).`],
    [/^Fin du scénario (\w+)$/, m => `End of scenario ${m[1]}`],
    [/^Scénario (\w+) : (.+)$/, m => `Scenario ${m[1]}: ${en(m[2])}`],
    [/^Le scénario n'a pas pu se terminer : (.+)\. Relancez-le\.$/, m => `The scenario could not finish: ${en(m[1])}. Run it again.`],
    [/^Approbation demandée dans (?:Claude Code|l'agent \((.+?)\)) : (.+)$/, m => `Approval requested in ${m[1] || "Claude Code"}: ${en(m[2])}`],
    [/^Proxy connecté à (.+)$/, m => `Proxy connected to ${m[1]}`],
    [/^Appel d'un outil masqué par AgentShield : (.+)$/, m => `Call to a tool hidden by AgentShield: ${m[1]}`],
    [/^Enquêteur indisponible : (.+)$/, m => `Investigator unavailable: ${m[1]}`],
    [/^Gravité (\w+)(.*)$/, m => `Severity: ${m[1]}${m[2]}`],
    [/^(source|accès|tentative|blocage)(, \S+)?$/, m => ROLES[m[1]] + (m[2] || "")],
    [/^Cas manqués : (.+)\.$/, m => m[1] === "aucun" ? "Missed cases: none."
      : `Missed cases: ${m[1].replace(/(\w+) \((.+?)\)(?=, [A-Z]\d|$)/g, (_, id, title) => `${id} (${en(title)})`)}.`],
    [/^E-mail normal : (.+)$/, m => `Normal email: ${m[1]}`],
    [/^(\s*sensitive_read: ask\s+)# toute lecture de secret demande une approbation$/, m => `${m[1]}# every secret read asks for approval`],
    [/^# Domaines impliqués \(ne jamais les ajouter à egress_allowlist\) : (.+)$/, m => `# Domains involved (never add them to egress_allowlist): ${m[1]}`]
  ];

  function en(text) {
    if (Object.hasOwn(EN, text)) return EN[text];
    for (const [re, fn] of PATTERNS) { const m = re.exec(text); if (m) return fn(m); }
    return text;
  }

  function translate(raw) {
    const core = raw.trim();
    if (!core) return raw;
    const out = core.includes("\n") ? core.split("\n").map(en).join("\n") : en(core);
    return out === core ? raw : raw.replace(core, () => out);
  }

  function save(code) { try { localStorage.setItem("agentshield-lang", code); } catch { /* storage blocked */ } }

  function initial() {
    const asked = new URLSearchParams(location.search).get("lang");
    if (asked === "en" || asked === "fr") { save(asked); return asked; }  // kept on the next pages
    try { const saved = localStorage.getItem("agentshield-lang"); if (saved === "en" || saved === "fr") return saved; } catch { /* storage blocked */ }
    return (navigator.language || "fr").toLowerCase().startsWith("en") ? "en" : "fr";
  }

  let lang = initial();
  const french = new WeakMap();   // text node or attribute owner -> its original French text

  function doText(node) {
    const tag = node.parentElement && node.parentElement.tagName;
    if (tag === "SCRIPT" || tag === "STYLE") return;
    if (lang === "en") {
      if (french.has(node)) return;
      const out = translate(node.data);
      if (out !== node.data) { french.set(node, node.data); node.data = out; }
    } else if (french.has(node)) { node.data = french.get(node); french.delete(node); }
  }

  function doAttr(el) {
    const name = el.tagName === "META" ? (el.name === "description" ? "content" : null) : "aria-label";
    if (!name || !el.hasAttribute(name)) return;
    if (lang === "en") {
      if (french.has(el)) return;
      const old = el.getAttribute(name), out = translate(old);
      if (out !== old) { french.set(el, old); el.setAttribute(name, out); }
    } else if (french.has(el)) { el.setAttribute(name, french.get(el)); french.delete(el); }
  }

  function walk(root) {
    if (root.nodeType === Node.TEXT_NODE) return doText(root);
    if (root.nodeType !== Node.ELEMENT_NODE) return;
    doAttr(root);
    root.querySelectorAll("[aria-label], meta[name=description]").forEach(doAttr);
    const it = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (it.nextNode()) doText(it.currentNode);
  }

  function apply() {
    document.documentElement.lang = lang;
    walk(document.documentElement);
    document.querySelectorAll("[data-lang]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.lang === lang)));
  }

  function set(next) {
    lang = next;
    save(next);
    apply();
  }

  // Pages add content as they run: translate it before it is painted.
  new MutationObserver(list => {
    if (lang === "en") for (const m of list) m.addedNodes.forEach(walk);
  }).observe(document.documentElement, {childList: true, subtree: true});

  document.addEventListener("click", ev => {
    const b = ev.target.closest && ev.target.closest("[data-lang]");
    if (b) set(b.dataset.lang);
  });

  const css = document.createElement("style");
  css.textContent = `.lang{display:inline-flex;gap:2px;flex:none}
.lang button{font:inherit;font-size:13px;color:inherit;background:none;border:0;border-radius:6px;padding:4px 8px;min-width:32px;cursor:pointer;opacity:.7}
.lang button:hover{opacity:1}
.lang button[aria-pressed=true]{opacity:1;font-weight:600;background:color-mix(in srgb,currentColor 12%,transparent)}`;
  document.head.append(css);

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("[data-lang-switch]").forEach(slot => {
      slot.className = "lang";
      slot.setAttribute("role", "group");
      slot.setAttribute("aria-label", "Langue / Language");
      for (const [code, name] of [["fr", "Français"], ["en", "English"]]) {
        const b = document.createElement("button");
        b.type = "button"; b.dataset.lang = code; b.textContent = code.toUpperCase(); b.title = name; b.lang = code;
        slot.append(b);
      }
    });
    apply();
  });

  window.asT = text => lang === "en" ? translate(String(text)) : String(text);
})();
