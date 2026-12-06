import threading

import pytest
import requests
from werkzeug.serving import make_server

from api.not_client import NotClient
from app import not_app

AYSE = {"email": "ayse@ornek.com", "sifre": "Ayse12345", "ad": "Ayşe"}
MEHMET = {"email": "mehmet@ornek.com", "sifre": "Mehmet12345", "ad": "Mehmet"}


@pytest.fixture(scope="session")
def base_url():
    sunucu = make_server("127.0.0.1", 0, not_app.app)
    threading.Thread(target=sunucu.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{sunucu.server_port}"
    sunucu.shutdown()


@pytest.fixture(autouse=True)
def temiz_veri(base_url):
    requests.post(f"{base_url}/api/test/reset")


@pytest.fixture
def client(base_url):
    """Giriş yapmamış istemci."""
    return NotClient(base_url)


def _girisli(base_url, kisi):
    c = NotClient(base_url)
    assert c.register(kisi["email"], kisi["sifre"], kisi["ad"]).status_code == 201
    assert c.login(kisi["email"], kisi["sifre"]).status_code == 200
    return c


@pytest.fixture
def ayse(base_url):
    """Kayıtlı ve giriş yapmış kullanıcı: Ayşe."""
    return _girisli(base_url, AYSE)


@pytest.fixture
def mehmet(base_url):
    """İkinci kullanıcı: Mehmet. Yetki testlerinde 'başkası' rolünde."""
    return _girisli(base_url, MEHMET)


@pytest.fixture
def mehmetin_notu(mehmet):
    """Mehmet'in gizli notu. Ayşe bunu hiçbir yoldan görmemeli."""
    return mehmet.not_ekle("Banka", "Mehmet'in gizli notu").json()
