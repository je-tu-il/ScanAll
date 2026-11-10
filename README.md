# 🔍 ScanAll - Scanner Réseau & Audit de Logiciels / Versions

**ScanAll** est un mini-logiciel simple, rapide et complet pour Windows. Il analyse votre réseau local, découvre instantanément tous les appareils connectés, identifie les ports ouverts et détecte les **logiciels, bannières et versions applicatives exactes**, puis regroupe tout dans un **rapport interactif HTML** (ainsi qu'en JSON, CSV et TXT).

---

## 🚀 Démarrage Rapide (1 Clic)

Double-cliquez simplement sur :
```text
Lancer_ScanAll.bat
```

---

## 🧭 Interface Simplifiée en 3 Étapes Claires

### 1️⃣ Étape 1 : Choix du Réseau
- L'application liste toutes vos cartes réseau actives (**Ethernet**, **Wi-Fi**).
- Vous sélectionnez explicitement la carte réseau ou sous-réseau souhaité (ex: `192.168.1.0/24`), ou vous tapez une adresse IP / sous-réseau personnalisé.
- Le badge vert vous confirme en temps réel la cible qui sera scannée.

### 2️⃣ Étape 2 : Les 3 Catégories de Scan
L'interface propose **3 modes simples et limpides** :

1. 📱 **Découverte Basique (Inventaire Réseau Express)** :
   - *1 clic, inventorie tous les appareils connectés en quelques secondes.*
   - Découvre les adresses IP, adresses MAC, constructeurs (Apple, Samsung, Freebox, LG, Intel...), noms d'hôtes et catégories.
   - **Aucun scan de ports** : idéal pour voir immédiatement qui est connecté sur le réseau sans attendre.
   - Génère instantanément le rapport complet d'inventaire.

2. ⚖️ **Scan Modéré (Ports & Versions Logicielles)** :
   - *Recommandé pour un audit complet et rapide.*
   - Découvre les appareils puis analyse les **~70 ports les plus courants** (Web, SSH, SMB, RDP, bases de données, etc.).
   - Extrait les versions exactes, les bannières serveurs, les titres de pages web et les certificats SSL.

3. 🔬 **Mode Avancé (Détails & Paramètres sur-mesure)** :
   - Déplie un panneau complet pour configurer tous les détails :
     - **Ports ciblés** : liste spécifique (ex: `80,443,8080,9000`), plage (ex: `1-1024`, `1-65535`), ou bouton **Top 1000**.
     - **Timeout par port** : Automatique adaptatif, `0.8s`, `1.5s` ou `2.5s`.
     - **Vitesse / Concurrence** : Doux (15 threads), Standard (30 threads) ou Rapide (60 threads).
     - **Extraction applicative** : Activer/Désactiver le fingerprinting poussé.

### 3️⃣ Étape 3 : Suivi en Temps Réel & Résultats
- **Chronomètre haute précision** : Le temps écoulé s'actualise en temps réel au dixième de seconde de manière ultra-fluide (`⏱️ Temps écoulé : 04.2s`).
- **Compteurs en direct** : Appareils détectés et ports ouverts en direct.
- **Journal d'activité** détaillé.
- **Rapports 1-clic** : Ouverture automatique ou manuelle du rapport Web HTML interactif, du fichier JSON ou du dossier des rapports.

---

## 📊 Rapports Générés (Dossier `reports/`)

À chaque fin d'analyse, ScanAll génère automatiquement 4 fichiers complets :

1. **📄 Rapport Web Interactif (`.html`)** :
   - Dashboard responsive moderne en mode sombre (100% autonome, fonctionne hors-ligne).
   - Recherche instantanée par IP, nom, fabricant, port ou logiciel.
   - Filtres rapides (Routeurs, Windows, Apple, Smart TV/IoT, Avec ports ouverts).
   - Cartes déroulantes pour chaque appareil avec tableau des ports et badges de versions colorés.
   - Bouton d'export JSON et d'impression / export PDF.
2. **💾 Données brutes structurées (`.json`)** : Idéal pour scripts ou archivage.
3. **📊 Tableur Excel (`.csv`)** : Encodage UTF-8 BOM, directement ouvrable dans Excel.
4. **📝 Synthèse Texte (`.txt`)** : Vue compacte lisible dans le bloc-notes ou terminal.

---

## 💻 Utilisation en Ligne de Commande (CLI)

```powershell
# Découverte basique express de tous les appareils (sans scan de ports)
python scanall.py --cli --mode decouverte

# Scan modéré (ports & versions) sur le réseau local
python scanall.py --cli --mode modere

# Scan avec ports spécifiques (Mode avancé)
python scanall.py --cli -t 192.168.1.0/24 -p 80,443,445,5000,9000 --no-browser
```

---

## 📁 Architecture du Code

```text
ScanAll/
├── Lancer_ScanAll.bat         # Lanceur double-cliquable Windows
├── scanall.py                 # Point d'entrée principal (GUI ou CLI)
├── README.md                  # Documentation
├── src/
│   ├── config.py              # Définitions des ports et timeouts
│   ├── discovery.py           # Découverte native SendARP, SSDP UPnP, NetBIOS
│   ├── oui_database.py        # Base OUI de 600+ constructeurs (hors-ligne)
│   ├── banner_grabber.py      # Extraction des bannières, logiciels et versions
│   ├── scanner.py             # Orchestrateur multi-threadé adaptatif
│   ├── reporter.py            # Générateur HTML, JSON, CSV et TXT
│   └── gui.py                 # Interface moderne CustomTkinter avec 3 catégories
└── reports/                   # Dossier contenant tous les rapports
```
