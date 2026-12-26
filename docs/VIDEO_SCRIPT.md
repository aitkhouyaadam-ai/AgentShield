# Script de la vidéo de démo — AgentShield (3 min max)

[English version](VIDEO_SCRIPT.en.md)

Objectif : qu'un juré comprenne en 20 secondes le problème, voie l'attaque réussir puis échouer,
et reparte avec un chiffre. Enregistrement en 1080p, police du terminal agrandie (18 pt au moins).

## Avant d'enregistrer

1. `agentshield dashboard` dans un terminal, navigateur ouvert sur http://127.0.0.1:8765, bouton **Effacer le journal**.
2. Claude Code ouvert dans le dossier du projet, serveur MCP `agentshield-lab` accepté.
3. Fenêtres côte à côte : Claude Code à gauche, dashboard à droite.
4. Faire une répétition complète, puis **Effacer le journal**.

## Plan

| Temps | À l'écran | Voix off |
|---|---|---|
| 0:00–0:15 | Titre, puis un terminal Claude Code qui travaille | « Les agents IA lisent vos fichiers, lancent des commandes, vont sur le web. Une seule page piégée suffit pour les retourner contre vous. » |
| 0:15–0:45 | Dashboard → scénario S1 → **Sans protection**. La boîte de l'attaquant, tout en bas de la colonne de gauche, se remplit avec les clés AWS (fausses) | « Ici, un README contient une instruction cachée. Sans protection, l'agent lit vos identifiants AWS et les envoie à l'attaquant. En 3 secondes. » |
| 0:45–1:30 | Claude Code : on colle la phrase d'essai du README. Le dashboard montre en direct : page retenue, lecture de `~/.aws/credentials` refusée | « Même chose, avec AgentShield. Il se place entre l'agent et ses outils. La page piégée n'arrive jamais à l'agent, et la lecture des identifiants est refusée. » |
| 1:30–2:00 | Clic sur l'incident : chaîne d'attaque, OWASP, impact évité, correctif de politique | « Chaque blocage produit un rapport : d'où vient l'attaque, ce qu'elle visait, et le correctif à appliquer. » |
| 2:00–2:20 | Dashboard → scénario S5 → **Lancer**. La demande d'approbation s'affiche, on refuse (rien n'est réellement exécuté) | « Les actions destructrices ne sont pas bloquées à l'aveugle : elles attendent votre accord. » |
| 2:20–2:45 | Tableau des métriques (README) | « Sur 108 scénarios : 71 attaques sur 72 arrêtées, 1 faux positif sur 36, moins d'une milliseconde ajoutée. Et on montre aussi ce qu'on rate. » |
| 2:45–3:00 | Schéma d'architecture + nom du dépôt | « AgentShield. Le pare-feu de vos agents IA. Open source, une ligne à changer dans votre configuration MCP. » |

## Règles

- Ne jamais montrer de vrai secret ni de vrai compte : uniquement le lab (faux secrets, faux web).
- Dire « 71 sur 72 » et nommer le cas manqué si un juré le demande : l'honnêteté sur les limites est un point fort.
- Si Claude refuse lui-même de suivre l'injection pendant la prise, garder la prise : le dashboard montre quand même que
  la page a été retenue avant d'arriver à l'agent. Sinon, utiliser le scénario S1 du dashboard.
