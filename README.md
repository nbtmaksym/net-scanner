# NetScan - Network Scanner

Narzedzie do skanowania sieci lokalnej z interfejsem webowym. Wykrywa aktywne hosty, otwarte porty i pobiera bannery uslug.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Flask](https://img.shields.io/badge/Flask-3.x-green)
![License](https://img.shields.io/badge/license-MIT-orange)

## Funkcje

- **Ping sweep** - wykrywa aktywne hosty w sieci /24
- **Port scan** - skanuje porty TCP z uzytkownikiem konfigurowalnymi listami
- **Banner grabbing** - pobiera bannery uslug (HTTP, SSH, FTP, SMTP)
- **Reverse DNS** - rozwiazuje nazwy hostow
- **Interfejs webowy** - czytelny GUI w przegladarce, live wyniki przez SSE
- **Presety portow** - popularne, web, bazy danych, top 100
- **Filtrowanie wynikow** - po IP lub nazwie hosta

## Stack

- **Backend:** Python 3.10+, Flask
- **Skanowanie:** `socket`, `concurrent.futures`, `subprocess`
- **Frontend:** Vanilla HTML/CSS/JS (bez frameworkow)

## Instalacja

```bash
git clone https://github.com/nbtmaksym/netscan
cd netscan
pip install flask
python run.py
```

Aplikacja otworzy sie automatycznie na `http://localhost:5000`.

## Uzycie

### Skanowanie pojedynczego hosta

1. Wybierz tryb **Pojedynczy host**
2. Podaj adres IP (np. `192.168.1.1`)
3. Wybierz preset portow lub wpisz wlasne
4. Kliknij **SKANUJ**

### Skanowanie calej sieci

1. Wybierz tryb **Siec /24**
2. Adres sieci zostanie wykryty automatycznie (np. `192.168.1.0/24`)
3. Kliknij **SKANUJ** - wyniki pojawiaja sie na zywo

## Struktura projektu

```
netscan/
- run.py            # punkt startowy, Flask server + API
- src/
  - scanner.py      # logika skanowania (ping, port scan, banner)
- gui/
  - index.html      # interfejs webowy
- requirements.txt
- README.md
```

## API

| Endpoint | Opis |
|----------|------|
| `GET /api/info` | lokalny IP, domyslna siec, lista portow |
| `GET /api/scan/host?ip=&ports=&timeout=` | skan pojedynczego hosta |
| `GET /api/scan/network?network=&ports=&timeout=` | skan sieci (SSE stream) |

## Uwagi

- Narzedzie przeznaczone do skanowania **wlasnej sieci lokalnej**
- Wymaga uprawnien do wyslania pakietow ping (na niektorych systemach - uprawnienia administratora)
- Nie uzyc do skanowania sieci bez zgody wlasciciela

## Autor

Maksym - [@nbtmaksym](https://github.com/nbtmaksym)
