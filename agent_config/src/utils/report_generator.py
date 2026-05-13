## report_generator.py

"""
Report Generator for DAST Reconnaissance
Generates JSON, PDF, HTML, and Markdown reports.
"""

import os
import re
import json
from datetime import datetime
from typing import Optional, Dict, Any

try:
    import markdown
except ImportError:
    markdown = None


class ReportGenerator:
    """
    Generates reports in multiple formats (JSON, Markdown, HTML, PDF).
    """

    def __init__(self, reports_dir: str = "reports"):
        self.reports_dir = reports_dir

    def _ensure_directory(self, path: str) -> None:
        """Create directory if it doesn't exist."""
        if not os.path.exists(path):
            os.makedirs(path)

    def _get_report_dir(self, domain: str) -> str:
        """Get the report directory for a domain."""
        clean_domain = re.sub(r'[^\w\.-]', '_', domain)
        report_dir = os.path.join(self.reports_dir, clean_domain)
        self._ensure_directory(report_dir)
        return report_dir

    def save_json(self, analysis_result: Dict[str, Any], domain: str) -> str:
        """
        Save analysis result as JSON file.
        
        Args:
            analysis_result: The raw analysis result from ReAct agent
            domain: Target domain
            
        Returns:
            Path to saved file
        """
        report_dir = self._get_report_dir(domain)
        file_path = os.path.join(report_dir, "analysis.json")
        
        # Build structured output
        output = {
            "metadata": {
                "target_domain": domain,
                "generated_at": datetime.now().isoformat(),
                "generator": "DAST - Dynamic Application Security Testing Suite",
                "version": "1.0"
            },
            "analysis": analysis_result.get("final_answer", {}),
            "reasoning_trace": {
                "tools_used": analysis_result.get("tools_used", []),
                "total_iterations": analysis_result.get("total_iterations", 0),
                "reasoning_steps": analysis_result.get("reasoning_steps", [])
            }
        }
        
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
        
        return file_path

    def _get_html_template(self, content: str, domain: str) -> str:
        """Generate HTML with styling from Markdown content."""
        if markdown:
            html_content = markdown.markdown(
                content,
                extensions=['tables', 'fenced_code', 'toc']
            )
        else:
            html_content = f"<pre>{content}</pre>"

        html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Assessment Report - {domain}</title>
    <style>
        :root {{
            --primary-color: #2563eb;
            --danger-color: #dc2626;
            --warning-color: #f59e0b;
            --success-color: #10b981;
            --info-color: #6366f1;
            --bg-color: #f8fafc;
            --text-color: #1e293b;
            --border-color: #e2e8f0;
        }}
        
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: var(--text-color);
            background-color: var(--bg-color);
            padding: 2rem;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 3rem;
            border-radius: 12px;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
        }}
        
        h1 {{
            color: var(--primary-color);
            border-bottom: 3px solid var(--primary-color);
            padding-bottom: 1rem;
            margin-bottom: 2rem;
            font-size: 2.5rem;
        }}
        
        h2 {{
            color: var(--text-color);
            margin-top: 2.5rem;
            margin-bottom: 1rem;
            padding-bottom: 0.5rem;
            border-bottom: 2px solid var(--border-color);
            font-size: 1.75rem;
        }}
        
        h3 {{
            color: var(--text-color);
            margin-top: 1.5rem;
            margin-bottom: 0.75rem;
            font-size: 1.25rem;
        }}
        
        h4 {{
            color: var(--text-color);
            margin-top: 1.25rem;
            margin-bottom: 0.5rem;
            font-size: 1.1rem;
        }}
        
        p {{
            margin-bottom: 1rem;
        }}
        
        ul, ol {{
            margin-bottom: 1rem;
            padding-left: 2rem;
        }}
        
        li {{
            margin-bottom: 0.5rem;
        }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 1.5rem 0;
            font-size: 0.95rem;
        }}
        
        th, td {{
            padding: 0.75rem 1rem;
            text-align: left;
            border: 1px solid var(--border-color);
        }}
        
        th {{
            background-color: var(--primary-color);
            color: white;
            font-weight: 600;
        }}
        
        tr:nth-child(even) {{
            background-color: #f8fafc;
        }}
        
        tr:hover {{
            background-color: #e2e8f0;
        }}
        
        code {{
            background-color: #f1f5f9;
            padding: 0.2rem 0.4rem;
            border-radius: 4px;
            font-family: 'Consolas', 'Monaco', monospace;
            font-size: 0.9em;
        }}
        
        pre {{
            background-color: #1e293b;
            color: #e2e8f0;
            padding: 1.5rem;
            border-radius: 8px;
            overflow-x: auto;
            margin: 1.5rem 0;
        }}
        
        pre code {{
            background: none;
            padding: 0;
            color: inherit;
        }}
        
        .critical {{
            background-color: #fef2f2;
            border-left: 4px solid var(--danger-color);
            padding: 1rem;
            margin: 1rem 0;
            border-radius: 0 8px 8px 0;
        }}
        
        .high {{
            background-color: #fff7ed;
            border-left: 4px solid #ea580c;
            padding: 1rem;
            margin: 1rem 0;
            border-radius: 0 8px 8px 0;
        }}
        
        .medium {{
            background-color: #fffbeb;
            border-left: 4px solid var(--warning-color);
            padding: 1rem;
            margin: 1rem 0;
            border-radius: 0 8px 8px 0;
        }}
        
        .low {{
            background-color: #f0fdf4;
            border-left: 4px solid var(--success-color);
            padding: 1rem;
            margin: 1rem 0;
            border-radius: 0 8px 8px 0;
        }}
        
        .info {{
            background-color: #eef2ff;
            border-left: 4px solid var(--info-color);
            padding: 1rem;
            margin: 1rem 0;
            border-radius: 0 8px 8px 0;
        }}
        
        .header {{
            text-align: center;
            margin-bottom: 3rem;
        }}
        
        .header p {{
            color: #64748b;
            font-size: 1.1rem;
        }}
        
        .footer {{
            margin-top: 3rem;
            padding-top: 1.5rem;
            border-top: 2px solid var(--border-color);
            text-align: center;
            color: #64748b;
            font-size: 0.9rem;
        }}
        
        @media print {{
            body {{
                padding: 0;
                background: white;
            }}
            
            .container {{
                box-shadow: none;
                padding: 1rem;
            }}
            
            h1, h2, h3 {{
                page-break-after: avoid;
            }}
            
            table, pre {{
                page-break-inside: avoid;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Security Assessment Report</h1>
            <p>Target: {domain}</p>
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        
        {html_content}
        
        <div class="footer">
            <p>Generated by DAST - Dynamic Application Security Testing Suite</p>
            <p>Report Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
    </div>
</body>
</html>
"""
        return html_template

    def save_markdown(self, content: str, domain: str) -> str:
        """
        Save report as Markdown file.
        
        Args:
            content: Report content in Markdown
            domain: Target domain
            
        Returns:
            Path to saved file
        """
        report_dir = self._get_report_dir(domain)
        file_path = os.path.join(report_dir, "report.md")
        
        full_content = f"""---
title: Security Assessment Report
target: {domain}
generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
generator: DAST - Dynamic Application Security Testing Suite
---

{content}
"""
        
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(full_content)
        
        return file_path

    def save_html(self, content: str, domain: str) -> str:
        """
        Save report as HTML file.
        
        Args:
            content: Report content in Markdown
            domain: Target domain
            
        Returns:
            Path to saved file
        """
        report_dir = self._get_report_dir(domain)
        file_path = os.path.join(report_dir, "report.html")
        
        html_content = self._get_html_template(content, domain)
        
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return file_path

    def save_pdf(self, content: str, domain: str) -> Optional[str]:
        """
        Save report as PDF file.
        
        Args:
            content: Report content in Markdown
            domain: Target domain
            
        Returns:
            Path to saved file, or None if PDF generation failed
        """
        report_dir = self._get_report_dir(domain)
        file_path = os.path.join(report_dir, "report.pdf")
        
        html_content = self._get_html_template(content, domain)
        
        pdf_generated = False
        
        # Method 1: Try weasyprint
        try:
            from weasyprint import HTML
            HTML(string=html_content).write_pdf(file_path)
            pdf_generated = True
        except ImportError:
            pass
        except Exception as e:
            print(f"  ⚠️  WeasyPrint failed: {e}")
        
        # Method 2: Try pdfkit
        if not pdf_generated:
            try:
                import pdfkit
                pdfkit.from_string(html_content, file_path)
                pdf_generated = True
            except ImportError:
                pass
            except Exception as e:
                print(f"  ⚠️  pdfkit failed: {e}")
        
        # Method 3: Try reportlab
        if not pdf_generated:
            try:
                from reportlab.lib.pagesizes import letter
                from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
                from reportlab.lib.styles import getSampleStyleSheet
                
                doc = SimpleDocTemplate(file_path, pagesize=letter)
                styles = getSampleStyleSheet()
                story = []
                
                for line in content.split('\n'):
                    if line.strip():
                        if line.startswith('# '):
                            story.append(Paragraph(line[2:], styles['Heading1']))
                        elif line.startswith('## '):
                            story.append(Paragraph(line[3:], styles['Heading2']))
                        elif line.startswith('### '):
                            story.append(Paragraph(line[4:], styles['Heading3']))
                        else:
                            story.append(Paragraph(line, styles['Normal']))
                        story.append(Spacer(1, 12))
                
                doc.build(story)
                pdf_generated = True
            except ImportError:
                pass
            except Exception as e:
                print(f"  ⚠️  reportlab failed: {e}")
        
        if not pdf_generated:
            print("  ⚠️  PDF generation failed. Install weasyprint, pdfkit, or reportlab.")
            print("     pip install weasyprint")
            return None
        
        return file_path

    def generate_all(
        self,
        content: str,
        domain: str,
        analysis_result: Dict[str, Any] = None,
        formats: list = None,
        verbose: bool = True
    ) -> dict:
        """
        Generate reports in all specified formats.
        
        Args:
            content: Report content in Markdown
            domain: Target domain
            analysis_result: Raw analysis result for JSON export
            formats: List of formats ['json', 'md', 'html', 'pdf']
            verbose: Whether to print progress
            
        Returns:
            Dictionary of format -> file_path
        """
        if formats is None:
            formats = ['json', 'md', 'html', 'pdf']
        
        results = {}
        
        if verbose:
            print(f"\n  📁 Generating reports for {domain}...")
        
        # Save JSON analysis
        if 'json' in formats and analysis_result:
            try:
                path = self.save_json(analysis_result, domain)
                results['json'] = path
                if verbose:
                    print(f"  ✅ JSON: {path}")
            except Exception as e:
                if verbose:
                    print(f"  ❌ JSON failed: {e}")
        
        # Save Markdown
        if 'md' in formats:
            try:
                path = self.save_markdown(content, domain)
                results['md'] = path
                if verbose:
                    print(f"  ✅ Markdown: {path}")
            except Exception as e:
                if verbose:
                    print(f"  ❌ Markdown failed: {e}")
        
        # Save HTML
        if 'html' in formats:
            try:
                path = self.save_html(content, domain)
                results['html'] = path
                if verbose:
                    print(f"  ✅ HTML: {path}")
            except Exception as e:
                if verbose:
                    print(f"  ❌ HTML failed: {e}")
        
        # Save PDF
        if 'pdf' in formats:
            try:
                path = self.save_pdf(content, domain)
                if path:
                    results['pdf'] = path
                    if verbose:
                        print(f"  ✅ PDF: {path}")
            except Exception as e:
                if verbose:
                    print(f"  ❌ PDF failed: {e}")
        
        return results