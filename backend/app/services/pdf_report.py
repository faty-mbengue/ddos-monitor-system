import os
from jinja2 import Environment, FileSystemLoader
from weasyprint import HTML

# Pointer vers backend/app/templates
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")

def generate_alert_pdf(alert_data: dict, output_path: str):
    env = Environment(loader=FileSystemLoader(TEMPLATES_DIR))
    template = env.get_template("template_rapport.html")
    
    html_content = template.render(alert=alert_data)
    HTML(string=html_content).write_pdf(output_path)
