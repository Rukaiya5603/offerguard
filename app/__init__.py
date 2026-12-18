import os
from flask import Flask
from .db import init_db
from .routes import bp


def create_app(test_config=None):
    app = Flask(__name__, template_folder="templates", static_folder="static")

    default_db = os.environ.get("DATABASE_PATH", os.path.join(os.getcwd(), "offerguard.db"))
    app.config.from_mapping(
        DATABASE_PATH=default_db,
        JSON_SORT_KEYS=False,
    )

    if test_config:
        app.config.update(test_config)

    db_dir = os.path.dirname(app.config["DATABASE_PATH"])
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    init_db(app.config["DATABASE_PATH"])
    app.register_blueprint(bp)

    return app
