from flask import Flask, jsonify, send_from_directory, request
from pathlib import Path
import os
import sys
import argparse
import socket
import logging

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

# Import blueprints for modular backend routes
from auth.routes import auth_bp
from rides.routes import rides_bp
from messaging.routes import messaging_bp
from payments.routes import payments_bp
from admin.routes import admin_bp

# Middleware imports
from middleware.security import SecurityHeadersMiddleware
from middleware.compliance import DataPrivacyMiddleware

app = Flask(__name__)

# Configure JSON responses
app.config['JSONIFY_PRETTYPRINT_REGULAR'] = False
app.config['JSON_SORT_KEYS'] = False

# Register blueprints
app.register_blueprint(auth_bp, url_prefix='/api/auth')
app.register_blueprint(rides_bp, url_prefix='/api/rides')
app.register_blueprint(messaging_bp, url_prefix='/api/messaging')
app.register_blueprint(payments_bp, url_prefix='/api/payments')
app.register_blueprint(admin_bp, url_prefix='/api/admin')


# Middleware setup
@app.before_request
def before_request_middleware():
    # Security headers middleware
    SecurityHeadersMiddleware.apply_headers()
    # Data privacy compliance middleware
    DataPrivacyMiddleware.enforce_compliance()


# Serve smoke-test HTML at root
@app.route('/')
def serve_index():
    base_path = Path(__file__).resolve().parent
    try:
        return send_from_directory(base_path, 'test_index.html')
    except Exception as e:
        app.logger.error(f"Error serving index file: {e}")
        return "Index file not found", 404


# Health/status endpoint
@app.route('/api/health')
def health_check():
    return jsonify({"status": "ok"}), 200


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('', 0))
        return s.getsockname()[1]


def parse_cli_args():
    parser = argparse.ArgumentParser(description="Run the Carpool Flask server.")
    parser.add_argument('--host', type=str, default='0.0.0.0', help='Host to listen on')
    parser.add_argument('--port', type=int, help='Port to listen on')
    args, unknown = parser.parse_known_args()
    return args.host, args.port


def configure_logging():
    logging.basicConfig(
        level=logging.INFO,
        format='[%(asctime)s] %(levelname)s in %(module)s: %(message)s'
    )


if __name__ == "__main__":
    configure_logging()
    host, port = parse_cli_args()

    # Environment variable overrides
    env_port = os.getenv('PREVIEW_SERVER_PORT') or os.getenv('PORT')
    if env_port:
        try:
            port = int(env_port)
        except ValueError:
            app.logger.warning(f"Invalid port value in environment: {env_port}")

    if not port:
        port = find_free_port()

    app.logger.info(f"Starting server on {host}:{port}")
    # Run with debug=False to avoid multiprocessing semaphore leaks
    app.run(host=host, port=port, debug=False)