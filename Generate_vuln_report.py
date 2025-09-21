import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta

# --- Fonctions de Génération (Logique Métier) ---

def map_cvss_to_severity(cvss):
    """Fait correspondre un score CVSS à une sévérité de 1 à 5."""
    if cvss >= 9.0: return 5
    if cvss >= 7.0: return 4
    if cvss >= 4.0: return 3
    if cvss >= 2.0: return 2
    return 1

def generate_assets(num_assets):
    """Génère un DataFrame d'actifs."""
    if num_assets <= 0:
        return pd.DataFrame()
        
    assets = []
    asset_types = {
        "Windows 10": 0.35, "Windows 11": 0.25, "Windows Server 2012": 0.03,
        "Windows Server 2016": 0.05, "Windows Server 2019": 0.08, "Windows Server 2022": 0.04,
        "Windows Server 2025": 0.01, "Red Hat 7": 0.03, "Red Hat 8": 0.06,
        "Red Hat 9": 0.02, "Cisco Router": 0.03, "Cisco Switch": 0.02,
        "Proxy Appliance": 0.015, "VPN Gateway": 0.015,
    }
    
    os_list = np.random.choice(list(asset_types.keys()), size=num_assets, p=list(asset_types.values()))
    
    for i, os_choice in enumerate(os_list):
        hostname = f"HOST-{random.randint(10000, 99999)}-{i}"
        assets.append({
            "IP": f"10.{random.randint(10, 150)}.{random.randint(0, 254)}.{random.randint(1, 254)}",
            "FQDN": f"{hostname.lower()}.corp.example.com",
            "NetBIOS": hostname,
            "OS": os_choice,
            "CI": f"VP{random.randint(100, 999)}",
            "Location": random.choices(["AMER", "EMEA", "APAC"], k=1)[0]
                            })
    return pd.DataFrame(assets)

def generate_vulnerabilities(num_vulns):
    """Génère un DataFrame de vulnérabilités."""
    if num_vulns <= 0:
        return pd.DataFrame()

    vulnerabilities = []
    cve_years = range(2015, 2026)
    vuln_titles = ["Remote Code Execution", "Elevation of Privilege", "Denial of Service", "Information Disclosure", "Security Feature Bypass"]
    categories = ["Windows", "Linux", "Network Device", "Web Server", "Database", "Software"]
    
    # Génère des scores CVSS avec une distribution plus réaliste (plus de scores moyens)
    cvss_scores = np.round(np.clip(np.random.beta(a=2.5, b=4.0, size=num_vulns) * 10, 0.1, 10.0), 1)

    for i in range(num_vulns):
        cvss = cvss_scores[i]
        severity = map_cvss_to_severity(cvss)
        
        vulnerabilities.append({
            "QID": 300000 + i + random.randint(1, 100000), # Ajout d'aléa pour éviter les QID séquentiels
            "CVE ID": f"CVE-{random.choice(cve_years)}-{random.randint(2000, 99999)}",
            "Title": f"{random.choice(categories)} {random.choice(vuln_titles)} Vulnerability",
            "CVSS Base": cvss,
            "Severity": severity,
            "Exploitability": random.randint(1, 4),
            "Category": random.choice(categories)
        })
        
    return pd.DataFrame(vulnerabilities)

def generate_detections(df_assets, df_vulns, num_detections):
    """Génère le rapport final de détections en associant actifs et vulnérabilités."""
    if num_detections <= 0 or df_assets.empty or df_vulns.empty:
        return pd.DataFrame()

    asset_indices = np.random.randint(0, len(df_assets), size=num_detections)
    vuln_indices = np.random.randint(0, len(df_vulns), size=num_detections)

    df_assets_sample = df_assets.iloc[asset_indices].reset_index(drop=True)
    df_vulns_sample = df_vulns.iloc[vuln_indices].reset_index(drop=True)
    
    df_report = pd.concat([df_assets_sample, df_vulns_sample], axis=1)

    today = datetime.now()
    df_report["First Found"] = [today - timedelta(days=random.randint(1, 730)) for _ in range(num_detections)]
    df_report["Last Found"] = df_report.apply(lambda row: row["First Found"] + timedelta(days=random.randint(0, 30)), axis=1)
    df_report["Scan date"] = today # Date de scan actuelle
    
    df_report["First Found"] = df_report["First Found"].dt.strftime('%Y-%m-%dT%H:%M:%SZ')
    df_report["Last Found"] = df_report["Last Found"].dt.strftime('%Y-%m-%dT%H:%M:%SZ')
    df_report["Scan date"] = df_report["Scan date"].dt.strftime('%Y-%m-%dT%H:%M:%SZ')   
    
    statuses = ["Active", "New", "Fixed", "Re-Opened"]
    df_report["Vuln Status"] = np.random.choice(statuses, size=num_detections, p=[0.70, 0.10, 0.15, 0.05])
    df_report["Solution"] = "Refer to vendor advisory for patch information."
    
    return df_report


# --- Classe de l'Application Graphique (GUI) ---

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Générateur de Données Qualys VMDR")
        self.geometry("650x450")

        self.asset_file_path = tk.StringVar()
        self.vuln_file_path = tk.StringVar()

        self.create_widgets()

    def create_widgets(self):
        # Configuration des colonnes
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=3)
        
        # --- Section Actifs ---
        assets_frame = ttk.LabelFrame(self, text="Étape 1: Gestion des Actifs", padding=(10, 5))
        assets_frame.grid(row=0, column=0, columnspan=2, sticky="ew", padx=10, pady=5)
        assets_frame.columnconfigure(1, weight=1)

        ttk.Label(assets_frame, text="Nouveaux assets à générer:").grid(row=0, column=0, sticky="w", pady=2)
        self.num_new_assets = ttk.Entry(assets_frame)
        self.num_new_assets.grid(row=0, column=1, sticky="ew")
        self.num_new_assets.insert(0, "1000")

        ttk.Button(assets_frame, text="Charger un fichier d'assets (.csv)...", command=self.load_asset_file).grid(row=1, column=0, sticky="ew", pady=5)
        self.asset_label = ttk.Label(assets_frame, textvariable=self.asset_file_path, foreground="blue")
        self.asset_label.grid(row=1, column=1, sticky="w", padx=5)
        self.asset_file_path.set("Aucun fichier chargé")

        # --- Section Vulnérabilités ---
        vulns_frame = ttk.LabelFrame(self, text="Étape 2: Gestion des Vulnérabilités", padding=(10, 5))
        vulns_frame.grid(row=1, column=0, columnspan=2, sticky="ew", padx=10, pady=5)
        vulns_frame.columnconfigure(1, weight=1)

        ttk.Label(vulns_frame, text="Nouvelles vulnérabilités à générer:").grid(row=0, column=0, sticky="w", pady=2)
        self.num_new_vulns = ttk.Entry(vulns_frame)
        self.num_new_vulns.grid(row=0, column=1, sticky="ew")
        self.num_new_vulns.insert(0, "500")

        ttk.Button(vulns_frame, text="Charger une base de vulns (.csv)...", command=self.load_vuln_file).grid(row=1, column=0, sticky="ew", pady=5)
        self.vuln_label = ttk.Label(vulns_frame, textvariable=self.vuln_file_path, foreground="blue")
        self.vuln_label.grid(row=1, column=1, sticky="w", padx=5)
        self.vuln_file_path.set("Aucun fichier chargé")

        # --- Section Génération ---
        gen_frame = ttk.LabelFrame(self, text="Étape 3: Génération du Rapport de Détections", padding=(10, 5))
        gen_frame.grid(row=2, column=0, columnspan=2, sticky="ew", padx=10, pady=5)
        gen_frame.columnconfigure(1, weight=1)

        ttk.Label(gen_frame, text="Nombre de détections à générer:").grid(row=0, column=0, sticky="w", pady=2)
        self.num_detections = ttk.Entry(gen_frame)
        self.num_detections.grid(row=0, column=1, sticky="ew")
        self.num_detections.insert(0, "10000")
        
        # --- Bouton Principal ---
        self.generate_button = ttk.Button(self, text="Lancer la Génération et Sauvegarder les Fichiers", command=self.run_generation)
        self.generate_button.grid(row=3, column=0, columnspan=2, sticky="ew", padx=10, pady=15, ipady=5)

        # --- Statut ---
        self.status_label = ttk.Label(self, text="Prêt à générer.", relief="sunken")
        self.status_label.grid(row=4, column=0, columnspan=2, sticky="ew", padx=10, pady=5)

    def load_asset_file(self):
        path = filedialog.askopenfilename(filetypes=[("Fichiers CSV", "*.csv")])
        if path:
            self.asset_file_path.set(path)

    def load_vuln_file(self):
        path = filedialog.askopenfilename(filetypes=[("Fichiers CSV", "*.csv")])
        if path:
            self.vuln_file_path.set(path)

    def run_generation(self):
        try:
            # 1. Valider et récupérer les entrées numériques
            num_assets = int(self.num_new_assets.get() or 0)
            num_vulns = int(self.num_new_vulns.get() or 0)
            num_detects = int(self.num_detections.get() or 0)
        except ValueError:
            messagebox.showerror("Erreur d'entrée", "Veuillez entrer des nombres valides.")
            return

        self.status_label.config(text="Traitement en cours...")
        self.update_idletasks() # Met à jour l'UI
        
        # 2. Gérer les actifs
        self.status_label.config(text="Gestion des actifs...")
        self.update_idletasks()
        df_new_assets = generate_assets(num_assets)
        df_loaded_assets = pd.DataFrame()
        if self.asset_file_path.get() != "Aucun fichier chargé":
            try:
                df_loaded_assets = pd.read_csv(self.asset_file_path.get())
            except Exception as e:
                messagebox.showerror("Erreur de Fichier", f"Impossible de lire le fichier d'actifs:\n{e}")
                self.status_label.config(text="Erreur.")
                return
        df_total_assets = pd.concat([df_loaded_assets, df_new_assets]).reset_index(drop=True)
        if df_total_assets.empty:
            messagebox.showwarning("Attention", "Aucun actif (chargé ou généré) n'est disponible. Le rapport sera vide.")
            self.status_label.config(text="Prêt.")
            return

        # 3. Gérer les vulnérabilités
        self.status_label.config(text="Gestion des vulnérabilités...")
        self.update_idletasks()
        df_new_vulns = generate_vulnerabilities(num_vulns)
        df_loaded_vulns = pd.DataFrame()
        if self.vuln_file_path.get() != "Aucun fichier chargé":
            try:
                df_loaded_vulns = pd.read_csv(self.vuln_file_path.get())
            except Exception as e:
                messagebox.showerror("Erreur de Fichier", f"Impossible de lire le fichier de vulnérabilités:\n{e}")
                self.status_label.config(text="Erreur.")
                return
        df_total_vulns = pd.concat([df_loaded_vulns, df_new_vulns]).reset_index(drop=True)
        if df_total_vulns.empty:
            messagebox.showwarning("Attention", "Aucune vulnérabilité (chargée ou générée) n'est disponible. Le rapport sera vide.")
            self.status_label.config(text="Prêt.")
            return

        # 4. Générer le rapport de détections
        self.status_label.config(text="Génération du rapport de détections...")
        self.update_idletasks()
        df_report = generate_detections(df_total_assets, df_total_vulns, num_detects)

        # 5. Sauvegarder les 3 fichiers
        self.status_label.config(text="Sauvegarde des fichiers...")
        self.update_idletasks()
        try:
            # Sauvegarder la base d'actifs COMPLÈTE
            path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("Fichiers CSV", "*.csv")], title="Sauvegarder la base d'actifs complète sous...")
            if path:
                df_total_assets.to_csv(path, index=False)
            
            # Sauvegarder la base de vulnérabilités COMPLÈTE
            path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("Fichiers CSV", "*.csv")], title="Sauvegarder la base de vulnérabilités complète sous...")
            if path:
                df_total_vulns.to_csv(path, index=False)

            # Sauvegarder le rapport de détections
            path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("Fichiers CSV", "*.csv")], title="Sauvegarder le rapport de détections sous...")
            if path:
                df_report.to_csv(path, index=False)
            
            self.status_label.config(text="Opération terminée avec succès !")
            messagebox.showinfo("Succès", "Tous les fichiers ont été générés et sauvegardés.")
        except Exception as e:
            messagebox.showerror("Erreur de Sauvegarde", f"Une erreur est survenue lors de la sauvegarde:\n{e}")
            self.status_label.config(text="Erreur.")

if __name__ == "__main__":
    print("Point de contrôle 1 : Le script démarre son exécution.")
    try:
        app = App()
        print("Point de contrôle 2 : L'objet de l'application a été créé.")
        app.mainloop()
        print("Point de contrôle 3 : L'application s'est terminée normalement.")
    except Exception as e:
        print(f"UNE ERREUR CRITIQUE EST SURVENUE : {e}")