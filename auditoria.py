import re

# Ruta del archivo de log en Ubuntu
log_file = "/var/log/auth.log"
# Archivo donde se guardará el resumen
report_file = "reporte_final.txt"

def analizar_seguridad():
    print("--- INICIANDO ESCANEO DE SEGURIDAD ---")
    
    intentos_fallidos = 0
    intentos_exitosos = 0
    ips_atacantes = set()

    try:
        with open(log_file, "r") as f:
            for linea in f:
                # Buscar patrones de fallos (Failed password)
                if "Failed password" in linea:
                    intentos_fallidos += 1
                    # Extraer la IP usando Regex
                    ip = re.search(r"from (\d+\.\d+\.\d+\.\d+)", linea)
                    if ip:
                        ips_atacantes.add(ip.group(1))
                
                # Buscar patrones de éxito (Accepted password)
                elif "Accepted password" in linea:
                    intentos_exitosos += 1

        # Guardar resultados en el reporte técnico
        with open(report_file, "w") as r:
            r.write("--- REPORTE DE INCIDENTES SSH ---\n")
            r.write(f"Total de intentos fallidos: {intentos_fallidos}\n")
            r.write(f"Total de accesos exitosos: {intentos_exitosos}\n")
            r.write("Direcciones IP con actividad sospechosa:\n")
            for ip in ips_atacantes:
                r.write(f"- {ip}\n")
        
        print("[V] Proceso terminado.")
        print(f"[R] Se analizaron {intentos_fallidos} fallos y {intentos_exitosos} exitos.")
        print(f"[E] Evidencia guardada en: {report_file}")

    except FileNotFoundError:
        print("[X] Error: No se encontro el archivo de log. Revisa los permisos.")

if __name__ == "__main__":
    analizar_seguridad()