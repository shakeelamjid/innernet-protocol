from runtime_config import configure
configure()
from app import create_app
app=create_app()
