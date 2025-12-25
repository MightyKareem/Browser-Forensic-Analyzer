"""
Professional Browser Forensic Analyzer
Version: 2.1
Features: Browser History/Passwords/Bookmarks Recovery with MFT Analysis
          Chrome v20 App-Bound Encryption Detection (Best Practice)
"""

import os
import sys
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, filedialog
import shutil
import sqlite3
import json
import base64
import binascii
import struct
import csv
from datetime import datetime, timedelta
from pathlib import Path
import logging
from typing import List, Tuple, Optional, Dict

# Cryptography imports
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    import win32crypt
except ImportError as e:
    print(f"Missing required module: {e}")
    print("Install: pip install cryptography pywin32")
    sys.exit(1)


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('forensic_analyzer.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class MFTAnalyzer:
    """Master File Table (MFT) Analyzer for NTFS file system forensics."""
    
    MFT_RECORD_SIZE = 1024
    FILE_SIGNATURE = b'FILE'
    
    @staticmethod
    def parse_mft_record(data: bytes) -> Optional[Dict]:
        """Parse a single MFT record and extract metadata."""
        if len(data) < 48:
            return None
            
        if data[0:4] != MFTAnalyzer.FILE_SIGNATURE:
            return None
        
        try:
            record = {
                'signature': data[0:4].decode('ascii'),
                'update_sequence_offset': struct.unpack('<H', data[4:6])[0],
                'update_sequence_size': struct.unpack('<H', data[6:8])[0],
                'log_file_sequence_number': struct.unpack('<Q', data[8:16])[0],
                'sequence_number': struct.unpack('<H', data[16:18])[0],
                'hard_link_count': struct.unpack('<H', data[18:20])[0],
                'first_attribute_offset': struct.unpack('<H', data[20:22])[0],
                'flags': struct.unpack('<H', data[22:24])[0],
                'used_size': struct.unpack('<I', data[24:28])[0],
                'allocated_size': struct.unpack('<I', data[28:32])[0],
                'base_record': struct.unpack('<Q', data[32:40])[0],
                'next_attribute_id': struct.unpack('<H', data[40:42])[0],
            }
            
            # Determine if file is in use
            record['in_use'] = bool(record['flags'] & 0x0001)
            record['is_directory'] = bool(record['flags'] & 0x0002)
            
            return record
        except Exception as e:
            logger.error(f"Error parsing MFT record: {e}")
            return None
    
    @staticmethod
    def analyze_file_mft(file_path: str, max_records: int = 10) -> List[Dict]:
        """Analyze file's MFT structure (simulated from file header)."""
        results = []
        try:
            with open(file_path, 'rb') as f:
                # Read first 10KB for analysis
                data = f.read(10240)
                
                # Try to find FILE signatures
                offset = 0
                while offset < len(data) - MFTAnalyzer.MFT_RECORD_SIZE:
                    if data[offset:offset+4] == MFTAnalyzer.FILE_SIGNATURE:
                        record = MFTAnalyzer.parse_mft_record(
                            data[offset:offset+MFTAnalyzer.MFT_RECORD_SIZE]
                        )
                        if record:
                            record['offset'] = offset
                            results.append(record)
                            if len(results) >= max_records:
                                break
                    offset += 512  # Check every sector
                    
        except Exception as e:
            logger.error(f"Error analyzing MFT: {e}")
        
        return results
    
    @staticmethod
    def format_mft_analysis(records: List[Dict]) -> str:
        """Format MFT analysis results for display."""
        if not records:
            return "No MFT records found in file header.\n\nNote: For database files, MFT records are typically not embedded.\nUse disk forensic tools to analyze actual NTFS MFT."
        
        output = "=== MFT RECORD ANALYSIS ===\n\n"
        for idx, record in enumerate(records, 1):
            output += f"Record #{idx} at offset 0x{record['offset']:08X}:\n"
            output += f"  Signature: {record['signature']}\n"
            output += f"  Sequence Number: {record['sequence_number']}\n"
            output += f"  Hard Links: {record['hard_link_count']}\n"
            output += f"  In Use: {'Yes' if record['in_use'] else 'No'}\n"
            output += f"  Is Directory: {'Yes' if record['is_directory'] else 'No'}\n"
            output += f"  Used Size: {record['used_size']} bytes\n"
            output += f"  Allocated Size: {record['allocated_size']} bytes\n"
            output += "\n"
        
        return output


class SQLiteAnalyzer:
    """SQLite database file analyzer with header and page analysis."""
    
    SQLITE_HEADER_SIZE = 100
    PAGE_SIZE_OFFSET = 16
    
    @staticmethod
    def analyze_header(db_path: str) -> Dict:
        """Analyze SQLite database header."""
        try:
            with open(db_path, 'rb') as f:
                header = f.read(SQLiteAnalyzer.SQLITE_HEADER_SIZE)
                
                if len(header) < 100:
                    return {'error': 'File too small to be SQLite database'}
                
                # Check magic string
                magic = header[0:16]
                if magic != b'SQLite format 3\x00':
                    return {'error': 'Not a valid SQLite database'}
                
                analysis = {
                    'magic_string': magic.decode('ascii', errors='ignore').strip('\x00'),
                    'page_size': struct.unpack('>H', header[16:18])[0],
                    'file_format_write': header[18],
                    'file_format_read': header[19],
                    'reserved_space': header[20],
                    'max_payload_fraction': header[21],
                    'min_payload_fraction': header[22],
                    'leaf_payload_fraction': header[23],
                    'file_change_counter': struct.unpack('>I', header[24:28])[0],
                    'database_size_pages': struct.unpack('>I', header[28:32])[0],
                    'first_freelist_page': struct.unpack('>I', header[32:36])[0],
                    'total_freelist_pages': struct.unpack('>I', header[36:40])[0],
                    'schema_cookie': struct.unpack('>I', header[40:44])[0],
                    'schema_format': struct.unpack('>I', header[44:48])[0],
                    'default_cache_size': struct.unpack('>I', header[48:52])[0],
                    'largest_root_page': struct.unpack('>I', header[52:56])[0],
                    'text_encoding': struct.unpack('>I', header[56:60])[0],
                    'user_version': struct.unpack('>I', header[60:64])[0],
                    'incremental_vacuum': struct.unpack('>I', header[64:68])[0],
                    'application_id': struct.unpack('>I', header[68:72])[0],
                    'version_valid_for': struct.unpack('>I', header[92:96])[0],
                    'sqlite_version': struct.unpack('>I', header[96:100])[0],
                }
                
                # Calculate actual page size (special case for 1)
                if analysis['page_size'] == 1:
                    analysis['page_size'] = 65536
                
                # Decode text encoding
                encoding_map = {1: 'UTF-8', 2: 'UTF-16le', 3: 'UTF-16be'}
                analysis['text_encoding_name'] = encoding_map.get(
                    analysis['text_encoding'], 'Unknown'
                )
                
                # Calculate database size
                analysis['database_size_bytes'] = (
                    analysis['database_size_pages'] * analysis['page_size']
                )
                
                return analysis
                
        except Exception as e:
            logger.error(f"Error analyzing SQLite header: {e}")
            return {'error': str(e)}
    
    @staticmethod
    def analyze_pages(db_path: str, max_pages: int = 5) -> List[Dict]:
        """Analyze SQLite database pages."""
        try:
            header_info = SQLiteAnalyzer.analyze_header(db_path)
            if 'error' in header_info:
                return []
            
            page_size = header_info['page_size']
            pages = []
            
            with open(db_path, 'rb') as f:
                for page_num in range(1, max_pages + 1):
                    offset = (page_num - 1) * page_size
                    f.seek(offset)
                    page_data = f.read(page_size)
                    
                    if len(page_data) < 8:
                        break
                    
                    # First byte indicates page type
                    page_type_byte = page_data[0]
                    page_types = {
                        0x02: 'Interior Index B-Tree',
                        0x05: 'Interior Table B-Tree',
                        0x0A: 'Leaf Index B-Tree',
                        0x0D: 'Leaf Table B-Tree',
                    }
                    
                    page_info = {
                        'page_number': page_num,
                        'offset': offset,
                        'size': len(page_data),
                        'type': page_types.get(page_type_byte, f'Unknown (0x{page_type_byte:02X})'),
                        'first_freeblock': struct.unpack('>H', page_data[1:3])[0],
                        'cell_count': struct.unpack('>H', page_data[3:5])[0],
                        'cell_content_offset': struct.unpack('>H', page_data[5:7])[0],
                    }
                    
                    pages.append(page_info)
            
            return pages
            
        except Exception as e:
            logger.error(f"Error analyzing SQLite pages: {e}")
            return []
    
    @staticmethod
    def format_header_analysis(header: Dict) -> str:
        """Format SQLite header analysis for display."""
        if 'error' in header:
            return f"Error: {header['error']}"
        
        output = "=== SQLITE DATABASE HEADER ANALYSIS ===\n\n"
        output += f"Magic String: {header['magic_string']}\n"
        output += f"Page Size: {header['page_size']} bytes\n"
        output += f"Database Size: {header['database_size_pages']} pages ({header['database_size_bytes']:,} bytes)\n"
        output += f"Text Encoding: {header['text_encoding_name']}\n"
        output += f"Schema Format: {header['schema_format']}\n"
        output += f"File Change Counter: {header['file_change_counter']}\n"
        output += f"User Version: {header['user_version']}\n"
        output += f"SQLite Version: {header['sqlite_version']}\n"
        output += f"Free Pages: {header['total_freelist_pages']}\n"
        output += f"Application ID: 0x{header['application_id']:08X}\n"
        
        return output
    
    @staticmethod
    def format_page_analysis(pages: List[Dict]) -> str:
        """Format SQLite page analysis for display."""
        if not pages:
            return "No pages analyzed."
        
        output = "\n=== SQLITE PAGE STRUCTURE ===\n\n"
        for page in pages:
            output += f"Page {page['page_number']} (Offset: 0x{page['offset']:08X}):\n"
            output += f"  Type: {page['type']}\n"
            output += f"  Size: {page['size']} bytes\n"
            output += f"  Cell Count: {page['cell_count']}\n"
            output += f"  Cell Content Offset: {page['cell_content_offset']}\n"
            output += f"  First Free Block: {page['first_freeblock']}\n"
            output += "\n"
        
        return output


class BrowserForensics:
    """Browser data forensics including history, passwords, and bookmarks."""
    
    CHROME_PATH = os.path.expanduser(r"~\AppData\Local\Google\Chrome\User Data")
    EDGE_PATH = os.path.expanduser(r"~\AppData\Local\Microsoft\Edge\User Data")
    
    @staticmethod
    def get_profiles(browser: str) -> List[str]:
        """Get available browser profiles."""
        base_path = BrowserForensics.CHROME_PATH if browser == "Chrome" else BrowserForensics.EDGE_PATH
        
        if not os.path.exists(base_path):
            return []
        
        valid_profiles = ["Default"] + [f"Profile {i}" for i in range(1, 9)]
        profiles = [f for f in os.listdir(base_path) if f in valid_profiles]
        return profiles
    
    @staticmethod
    def get_encryption_key(browser: str) -> Optional[bytes]:
        """Retrieve AES encryption key for password decryption."""
        try:
            if browser == "Chrome":
                local_state_path = os.path.join(BrowserForensics.CHROME_PATH, "Local State")
            else:
                local_state_path = os.path.join(BrowserForensics.EDGE_PATH, "Local State")
            
            with open(local_state_path, "r", encoding="utf-8") as file:
                local_state = json.load(file)
            
            encrypted_key = base64.b64decode(local_state["os_crypt"]["encrypted_key"])
            encrypted_key = encrypted_key[5:]  # Remove DPAPI prefix
            decrypted_key = win32crypt.CryptUnprotectData(encrypted_key, None, None, None, 0)[1]
            return decrypted_key
        except Exception as e:
            logger.error(f"Error getting encryption key: {e}")
            return None
    
    @staticmethod
    def decrypt_password(encrypted_password: bytes, key: bytes) -> str:
        """Decrypt AES-GCM encrypted password with multiple fallback methods."""
        if not encrypted_password or not key:
            return ""
        
        # BEST PRACTICE: Detect v20 App-Bound Encryption (Chrome)
        # Professional forensic tools detect v20 and skip decryption
        if encrypted_password.startswith(b'v20'):
            logger.warning("Detected v20 App-Bound Encryption - Chrome uses system-level protection")
            return "[Chrome App-Bound Encryption – Cannot Decrypt]"
        
        # Method 2: Try v10/v11 AES-GCM decryption (Edge's format)
        if encrypted_password.startswith(b'v10') or encrypted_password.startswith(b'v11'):
            try:
                iv = encrypted_password[3:15]
                ciphertext = encrypted_password[15:-16]
                auth_tag = encrypted_password[-16:]
                
                if len(iv) == 12 and len(auth_tag) == 16 and len(ciphertext) > 0:
                    try:
                        cipher = Cipher(
                            algorithms.AES(key),
                            modes.GCM(iv, auth_tag),
                            backend=default_backend()
                        )
                        decryptor = cipher.decryptor()
                        decrypted = decryptor.update(ciphertext) + decryptor.finalize()
                        result = decrypted.decode("utf-8", errors="ignore").strip()
                        if result:
                            return result
                    except Exception as aes_error:
                        logger.debug(f"v10/v11 AES-GCM decryption failed: {aes_error}")
            except Exception as e:
                logger.debug(f"Error in v10/v11 AES-GCM setup: {e}")
        
        # Method 3: Try Windows DPAPI decryption (legacy passwords)
        try:
            result = win32crypt.CryptUnprotectData(encrypted_password, None, None, None, 0)
            if result and result[1]:
                decrypted = result[1].decode("utf-8", errors="ignore").strip()
                if decrypted:
                    return decrypted
        except Exception as e:
            logger.debug(f"DPAPI decryption failed: {e}")
        
        # Method 4: Try UTF-8 passthrough (for plaintext passwords)
        try:
            result = encrypted_password.decode("utf-8", errors="ignore").strip()
            if result and not result.startswith('v'):
                return result
        except Exception as e:
            logger.debug(f"UTF-8 decode failed: {e}")
        
        return "[Unable to decrypt]"

    
    @staticmethod
    def fetch_history(browser: str, profile: str) -> List[Tuple]:
        """Fetch browser history."""
        try:
            if browser == "Chrome":
                history_path = os.path.join(BrowserForensics.CHROME_PATH, profile, "History")
            else:
                history_path = os.path.join(BrowserForensics.EDGE_PATH, profile, "History")
            
            if not os.path.exists(history_path):
                return []
            
            temp_path = "temp_history.db"
            if os.path.exists(temp_path):
                os.remove(temp_path)
            
            shutil.copy(history_path, temp_path)
            
            conn = sqlite3.connect(f"file:{temp_path}?mode=ro", uri=True)
            cursor = conn.cursor()
            
            query = """
                SELECT url, title, visit_count, last_visit_time, typed_count
                FROM urls
                ORDER BY last_visit_time DESC
                LIMIT 1000
            """
            cursor.execute(query)
            
            history = []
            for row in cursor.fetchall():
                url, title, visit_count, last_visit_time, typed_count = row
                
                # Convert Chrome timestamp to datetime
                if last_visit_time:
                    visit_time = datetime(1601, 1, 1) + timedelta(microseconds=last_visit_time)
                else:
                    visit_time = None
                
                history.append((url, title or "[No Title]", visit_count or 0, visit_time, typed_count or 0))
            
            cursor.close()
            conn.close()
            
            if os.path.exists(temp_path):
                os.remove(temp_path)
            
            return history
            
        except Exception as e:
            logger.error(f"Error fetching history: {e}")
            return []
    
    @staticmethod
    def fetch_passwords(browser: str, profile: str) -> List[Tuple]:
        """Fetch stored passwords."""
        try:
            if browser == "Chrome":
                login_path = os.path.join(BrowserForensics.CHROME_PATH, profile, "Login Data")
            else:
                login_path = os.path.join(BrowserForensics.EDGE_PATH, profile, "Login Data")
            
            if not os.path.exists(login_path):
                return []
            
            key = BrowserForensics.get_encryption_key(browser)
            if not key:
                return []
            
            temp_path = "temp_login.db"
            if os.path.exists(temp_path):
                os.remove(temp_path)
            
            shutil.copy(login_path, temp_path)
            
            conn = sqlite3.connect(temp_path)
            cursor = conn.cursor()
            
            query = """
                SELECT origin_url, username_value, password_value, date_created, date_last_used
                FROM logins
                ORDER BY date_last_used DESC
            """
            cursor.execute(query)
            
            passwords = []
            for row in cursor.fetchall():
                origin, username, encrypted_password, date_created, date_last_used = row
                
                if encrypted_password:
                    password = BrowserForensics.decrypt_password(encrypted_password, key)
                else:
                    password = ""
                
                # Convert timestamps
                created = datetime(1601, 1, 1) + timedelta(microseconds=date_created) if date_created else None
                last_used = datetime(1601, 1, 1) + timedelta(microseconds=date_last_used) if date_last_used else None
                
                passwords.append((origin, username or "[No Username]", password, created, last_used))
            
            cursor.close()
            conn.close()
            
            if os.path.exists(temp_path):
                os.remove(temp_path)
            
            return passwords
            
        except Exception as e:
            logger.error(f"Error fetching passwords: {e}")
            return []
    
    @staticmethod
    def fetch_bookmarks(browser: str, profile: str) -> List[Tuple]:
        """Fetch browser bookmarks."""
        try:
            if browser == "Chrome":
                bookmark_path = os.path.join(BrowserForensics.CHROME_PATH, profile, "Bookmarks")
            else:
                bookmark_path = os.path.join(BrowserForensics.EDGE_PATH, profile, "Bookmarks")
            
            if not os.path.exists(bookmark_path):
                return []
            
            with open(bookmark_path, "r", encoding="utf-8") as file:
                data = json.load(file)
            
            def extract_bookmarks(node, folder_path=""):
                """Recursively extract bookmarks."""
                bookmarks = []
                
                if isinstance(node, dict):
                    current_folder = folder_path
                    if "name" in node and node.get("type") != "url":
                        current_folder = f"{folder_path}/{node['name']}" if folder_path else node['name']
                    
                    if node.get("type") == "url":
                        date_added = node.get("date_added", 0)
                        # Ensure date_added is numeric
                        if isinstance(date_added, str):
                            try:
                                date_added = int(date_added)
                            except (ValueError, TypeError):
                                date_added = 0
                        bookmarks.append((
                            node.get("name", "[No Name]"),
                            node.get("url", ""),
                            folder_path,
                            date_added
                        ))
                    
                    if "children" in node:
                        for child in node["children"]:
                            bookmarks.extend(extract_bookmarks(child, current_folder))
                
                return bookmarks
            
            all_bookmarks = []
            roots = data.get("roots", {})
            for root_name, root_node in roots.items():
                all_bookmarks.extend(extract_bookmarks(root_node, root_name))
            
            return all_bookmarks
            
        except Exception as e:
            logger.error(f"Error fetching bookmarks: {e}")
            return []


class ForensicGUI:
    """Main GUI for the Forensic Browser Analyzer."""
    
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Professional Browser Forensic Analyzer v2.1")
        self.root.geometry("1400x850")
        self.root.configure(bg="#1e1e1e")
        
        self.setup_styles()
        self.create_menu()
        self.create_widgets()
        
        logger.info("Forensic Analyzer started")
    
    def setup_styles(self):
        """Configure professional modern UI styles."""
        style = ttk.Style()
        style.theme_use("clam")
        
        # Modern color scheme (VS Code inspired)
        bg_dark = "#1e1e1e"        # Main background
        bg_medium = "#252526"       # Secondary background
        bg_light = "#3e3e42"        # Hover/Light background
        bg_accent = "#007acc"       # Primary accent blue
        bg_accent_dark = "#005a9e"  # Darker blue
        bg_accent_light = "#0098ff" # Lighter blue
        fg_white = "#e0e0e0"        # Text color
        fg_bright = "#ffffff"       # Bright text
        
        # Notebook styling
        style.configure("TNotebook",
                       background=bg_dark,
                       borderwidth=0,
                       tabmargins=[0, 0, 0, 0])
        style.configure("TNotebook.Tab",
                       background=bg_medium,
                       foreground=fg_white,
                       padding=[25, 12],
                       font=("Segoe UI", 11, "bold"),
                       relief="flat",
                       borderwidth=0)
        style.map("TNotebook.Tab",
                 background=[("selected", bg_accent), ("active", bg_accent_dark)],
                 foreground=[("selected", fg_bright), ("active", fg_white)])
        
        # Frame styling
        style.configure("TFrame", background=bg_dark, relief="flat")
        
        # Label styling
        style.configure("TLabel",
                       background=bg_dark,
                       foreground=fg_white,
                       font=("Segoe UI", 10),
                       relief="flat")
        
        # Button styling - Enhanced
        style.configure("TButton",
                       background=bg_accent,
                       foreground=fg_bright,
                       padding=12,
                       font=("Segoe UI", 10, "bold"),
                       relief="flat",
                       borderwidth=0,
                       focuscolor="none",
                       highlightthickness=0)
        style.map("TButton",
                 background=[
                     ("active", bg_accent_light),
                     ("pressed", bg_accent_dark),
                     ("disabled", bg_medium)
                 ],
                 foreground=[
                     ("disabled", "#808080")
                 ])
        
        # Combobox styling
        style.configure("TCombobox",
                       background=bg_medium,
                       foreground=fg_white,
                       fieldbackground=bg_light,
                       font=("Segoe UI", 10),
                       borderwidth=1)
        
        # Treeview styling - Enhanced
        style.configure("Treeview",
                       background=bg_medium,
                       foreground=fg_white,
                       fieldbackground=bg_medium,
                       font=("Segoe UI", 9),
                       rowheight=25,
                       borderwidth=0)
        style.configure("Treeview.Heading",
                       background=bg_light,
                       foreground=fg_bright,
                       font=("Segoe UI", 10, "bold"),
                       borderwidth=0,
                       relief="flat")
        style.map("Treeview",
                 background=[("selected", bg_accent)],
                 foreground=[("selected", fg_bright)])
        style.map("Treeview.Heading",
                 background=[("active", bg_accent)])
        
        # Scrollbar styling
        style.configure("Vertical.TScrollbar",
                       background=bg_medium,
                       troughcolor=bg_dark,
                       borderwidth=0,
                       arrowcolor=fg_white)
        style.configure("Horizontal.TScrollbar",
                       background=bg_medium,
                       troughcolor=bg_dark,
                       borderwidth=0,
                       arrowcolor=fg_white)
    
    def create_menu(self):
        """Create menu bar."""
        menubar = tk.Menu(self.root, bg="#2d2d2d", fg="#ffffff")
        self.root.config(menu=menubar)
        
        # File menu
        file_menu = tk.Menu(menubar, tearoff=0, bg="#2d2d2d", fg="#ffffff")
        menubar.add_cascade(label="File", menu=file_menu)
        file_menu.add_command(label="Export Results", command=self.export_results)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.root.quit)
        
        # Tools menu
        tools_menu = tk.Menu(menubar, tearoff=0, bg="#2d2d2d", fg="#ffffff")
        menubar.add_cascade(label="Tools", menu=tools_menu)
        tools_menu.add_command(label="Clear All Results", command=self.clear_all)
        tools_menu.add_command(label="View Log File", command=self.view_log)
        
        # Help menu
        help_menu = tk.Menu(menubar, tearoff=0, bg="#2d2d2d", fg="#ffffff")
        menubar.add_cascade(label="Help", menu=help_menu)
        help_menu.add_command(label="About", command=self.show_about)
    
    def create_widgets(self):
        """Create main UI widgets."""
        # Status bar (create first so it's available to all tabs)
        self.status_bar = tk.Label(
            self.root,
            text="Ready",
            bd=1,
            relief=tk.SUNKEN,
            anchor=tk.W,
            bg="#2d2d2d",
            fg="#ffffff",
            font=("Segoe UI", 9)
        )
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Main notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Create tabs
        self.create_browser_tab("Chrome")
        self.create_browser_tab("Edge")
        self.create_notepad_viewer_tab()
    
    def create_browser_tab(self, browser: str):
        """Create tab for browser forensics."""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text=f"  {browser}  ")
        
        # Top control panel with better layout
        control_frame = ttk.Frame(frame)
        control_frame.pack(fill=tk.X, padx=12, pady=12)
        
        # Left section - Profile selection
        left_frame = ttk.Frame(control_frame)
        left_frame.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(left_frame, text="Profile:", font=("Segoe UI", 10, "bold")).pack(side=tk.LEFT, padx=8)
        profile_combo = ttk.Combobox(
            left_frame,
            values=BrowserForensics.get_profiles(browser),
            state="readonly",
            width=18,
            font=("Segoe UI", 10)
        )
        profile_combo.pack(side=tk.LEFT, padx=5)
        if BrowserForensics.get_profiles(browser):
            profile_combo.current(0)
        
        # Middle section - Action buttons
        button_frame = ttk.Frame(control_frame)
        button_frame.pack(side=tk.LEFT, padx=15)
        
        ttk.Button(
            button_frame,
            text="History",
            command=lambda: self.fetch_and_display(browser, profile_combo, "history"),
            width=14
        ).pack(side=tk.LEFT, padx=4)
        
        ttk.Button(
            button_frame,
            text="Passwords",
            command=lambda: self.fetch_and_display(browser, profile_combo, "passwords"),
            width=16
        ).pack(side=tk.LEFT, padx=4)
        
        ttk.Button(
            button_frame,
            text="Bookmarks",
            command=lambda: self.fetch_and_display(browser, profile_combo, "bookmarks"),
            width=16
        ).pack(side=tk.LEFT, padx=4)
        
        # Right section - Search
        search_frame = ttk.Frame(control_frame)
        search_frame.pack(side=tk.RIGHT, padx=10)
        
        ttk.Label(search_frame, text="Search:", font=("Segoe UI", 10)).pack(side=tk.LEFT, padx=5)
        search_entry = ttk.Entry(search_frame, width=25, font=("Segoe UI", 10))
        search_entry.pack(side=tk.LEFT, padx=5)
        ttk.Button(
            search_frame,
            text="Find",
            command=lambda: self.search_results(browser, search_entry.get()),
            width=8
        ).pack(side=tk.LEFT, padx=2)
        
        # Results area with notebook (3 tabs)
        results_notebook = ttk.Notebook(frame)
        results_notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Text view
        text_frame = ttk.Frame(results_notebook)
        results_notebook.add(text_frame, text="Text View")
        
        text_widget = scrolledtext.ScrolledText(
            text_frame,
            wrap=tk.WORD,
            bg="#2d2d2d",
            fg="#ffffff",
            font=("Consolas", 10),
            insertbackground="#ffffff"
        )
        text_widget.pack(fill=tk.BOTH, expand=True)
        
        # Table view
        table_frame = ttk.Frame(results_notebook)
        results_notebook.add(table_frame, text="Table View")
        
        # Scrollbars
        scroll_y = ttk.Scrollbar(table_frame, orient=tk.VERTICAL)
        scroll_x = ttk.Scrollbar(table_frame, orient=tk.HORIZONTAL)
        
        tree = ttk.Treeview(
            table_frame,
            yscrollcommand=scroll_y.set,
            xscrollcommand=scroll_x.set,
            selectmode="extended"
        )
        
        scroll_y.config(command=tree.yview)
        scroll_x.config(command=tree.xview)
        
        scroll_y.pack(side=tk.RIGHT, fill=tk.Y)
        scroll_x.pack(side=tk.BOTTOM, fill=tk.X)
        tree.pack(fill=tk.BOTH, expand=True)
        
        # MFT view tab
        mft_frame = ttk.Frame(results_notebook)
        results_notebook.add(mft_frame, text="MFT Analysis")
        
        mft_text = scrolledtext.ScrolledText(
            mft_frame,
            wrap=tk.WORD,
            bg="#2d2d2d",
            fg="#ffffff",
            font=("Consolas", 9),
            insertbackground="#ffffff"
        )
        mft_text.pack(fill=tk.BOTH, expand=True)
        
        # Store references
        setattr(self, f"{browser.lower()}_profile_combo", profile_combo)
        setattr(self, f"{browser.lower()}_text", text_widget)
        setattr(self, f"{browser.lower()}_tree", tree)
        setattr(self, f"{browser.lower()}_mft", mft_text)
        setattr(self, f"{browser.lower()}_search", search_entry)
        setattr(self, f"{browser.lower()}_data", [])
        setattr(self, f"{browser.lower()}_history_path", None)
    
    def create_notepad_viewer_tab(self):
        """Create Notepad file viewer tab (supports both Notepad and Notepad++)."""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="  Notepad  ")
        
        # Control panel
        control_frame = ttk.Frame(frame)
        control_frame.pack(fill=tk.X, padx=12, pady=12)
        
        ttk.Label(control_frame, text="Notepad++ Unsaved Tabs:", font=("Segoe UI", 11, "bold")).pack(side=tk.LEFT, padx=8)
        
        ttk.Button(
            control_frame,
            text="Refresh",
            command=self.refresh_notepad_plus_plus,
            width=14
        ).pack(side=tk.LEFT, padx=8)
        
        # Main content frame
        content_frame = ttk.Frame(frame)
        content_frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)
        
        # File list on left
        list_frame = ttk.Frame(content_frame)
        list_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=False, padx=5)
        
        ttk.Label(list_frame, text="Files:", font=("Segoe UI", 10, "bold")).pack()
        
        self.notepad_listbox = tk.Listbox(
            list_frame,
            height=20,
            width=35,
            bg="#3e3e42",
            fg="#e0e0e0",
            font=("Segoe UI", 10),
            selectmode=tk.SINGLE
        )
        self.notepad_listbox.pack(fill=tk.BOTH, expand=True, pady=5)
        self.notepad_listbox.bind('<<ListboxSelect>>', self.on_notepad_file_select)
        
        # Scrollbar for listbox
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.notepad_listbox.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.notepad_listbox.config(yscrollcommand=scrollbar.set)
        
        # Content on right
        content_right_frame = ttk.Frame(content_frame)
        content_right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5)
        
        # Tabs for content and metadata
        notepad_notebook = ttk.Notebook(content_right_frame)
        notepad_notebook.pack(fill=tk.BOTH, expand=True)
        
        # Content tab
        content_tab = ttk.Frame(notepad_notebook)
        notepad_notebook.add(content_tab, text="Content")
        
        self.notepad_content_text = scrolledtext.ScrolledText(
            content_tab,
            wrap=tk.WORD,
            bg="#2d2d2d",
            fg="#e0e0e0",
            font=("Consolas", 10),
            insertbackground="#0098ff"
        )
        self.notepad_content_text.pack(fill=tk.BOTH, expand=True)
        
        # Metadata tab
        metadata_tab = ttk.Frame(notepad_notebook)
        notepad_notebook.add(metadata_tab, text="Metadata")
        
        self.notepad_metadata_text = scrolledtext.ScrolledText(
            metadata_tab,
            wrap=tk.WORD,
            bg="#2d2d2d",
            fg="#e0e0e0",
            font=("Consolas", 10),
            insertbackground="#0098ff"
        )
        self.notepad_metadata_text.pack(fill=tk.BOTH, expand=True)
        
        # Load files initially
        self.refresh_notepad_plus_plus()
    

    def refresh_notepad_plus_plus(self):
        """Refresh Notepad++ open unsaved tabs/files."""
        try:
            self.update_status("Scanning Notepad++ for open unsaved tabs...")
            self.root.update()
            
            appdata_path = os.getenv('APPDATA')
            npp_backup_path = os.path.join(appdata_path, "Notepad++", "backup")
            npp_config_path = os.path.join(appdata_path, "Notepad++")
            
            self.notepad_listbox.delete(0, tk.END)
            self.notepad_files = {}
            
            # Check if Notepad++ is running
            try:
                import subprocess
                result = subprocess.run(['tasklist'], capture_output=True, text=True)
                npp_running = 'notepad++.exe' in result.stdout.lower()
            except:
                npp_running = False
            
            # Check backup folder for unsaved files
            if os.path.exists(npp_backup_path):
                try:
                    backup_files = os.listdir(npp_backup_path)
                    if backup_files:
                        for file in sorted(backup_files):
                            file_path = os.path.join(npp_backup_path, file)
                            if os.path.isfile(file_path):
                                # Extract original filename from backup filename
                                display_name = self._parse_npp_backup_name(file)
                                status = "[UNSAVED]" if npp_running else "[UNSAVED - Last Session]"
                                list_item = f"{status} {display_name}"
                                self.notepad_listbox.insert(tk.END, list_item)
                                self.notepad_files[list_item] = file_path
                except Exception as e:
                    logger.error(f"Error reading Notepad++ backup: {e}")
            
            # Try to read session.xml for currently open tabs
            session_file = os.path.join(npp_config_path, "session.xml")
            if os.path.exists(session_file):
                try:
                    with open(session_file, 'r', encoding='utf-8', errors='ignore') as f:
                        session_content = f.read()
                        # Look for file paths in the session
                        import re
                        file_refs = re.findall(r'filename="([^"]+)"', session_content)
                        if file_refs and self.notepad_listbox.size() == 0:
                            for file_ref in file_refs:
                                if file_ref:
                                    display = f"[OPEN - Current Session] {os.path.basename(file_ref)}"
                                    self.notepad_listbox.insert(tk.END, display)
                except Exception as e:
                    logger.debug(f"Could not parse session.xml: {e}")
            
            if self.notepad_listbox.size() == 0:
                self.notepad_listbox.insert(tk.END, "[No unsaved tabs found - Notepad++ may be closed]")
                self.update_status("No open unsaved tabs in Notepad++")
            else:
                self.update_status(f"Found {len(self.notepad_files)} unsaved Notepad++ tabs")
                logger.info(f"Loaded {len(self.notepad_files)} Notepad++ unsaved tabs")
            
        except Exception as e:
            logger.error(f"Error refreshing Notepad++: {e}")
            messagebox.showerror("Error", f"Error loading Notepad++ files: {str(e)}")
            self.update_status("Error loading files")
    
    def _parse_npp_backup_name(self, backup_filename: str) -> str:
        """Extract readable filename from Notepad++ backup filename."""
        # Backup files typically follow pattern: filename@timestamp or similar
        # Try to extract the original filename
        import re
        # Remove timestamp-like suffixes
        name = re.sub(r'@\d+$', '', backup_filename)
        name = re.sub(r'\.bak$', '', name)
        return name if name else backup_filename
    

    def _is_text_file(self, data: bytes) -> bool:
        """Check if file content appears to be text."""
        if not data:
            return False
        
        # Count printable characters
        printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
        return printable / len(data) > 0.75
    
    def on_notepad_file_select(self, event):
        """Handle Notepad/Notepad++ file selection and display content."""
        try:
            selection = self.notepad_listbox.curselection()
            if not selection:
                return
            
            selected_file = self.notepad_listbox.get(selection[0])
            self.update_status(f"Loading: {selected_file}...")
            self.root.update()
            
            # Check if this is a reference-only entry
            if "RECENT" in selected_file and selected_file not in self.notepad_files:
                self.notepad_content_text.delete(1.0, tk.END)
                self.notepad_content_text.insert(tk.END, "[This file is shown from Recent Documents]\n\nTo view this file, open it directly from the file location.")
                self.notepad_metadata_text.delete(1.0, tk.END)
                self.notepad_metadata_text.insert(tk.END, "This is a reference to a previously opened file.\nOpen it directly from File Explorer.")
                self.update_status("Ready")
                return
            
            file_path = self.notepad_files.get(selected_file)
            
            if not file_path:
                self.notepad_content_text.delete(1.0, tk.END)
                self.notepad_content_text.insert(tk.END, f"[File path not found in mapping]\n\nSelected: {selected_file}")
                self.update_status("Error: File not found")
                return
            
            if not os.path.exists(file_path):
                self.notepad_content_text.delete(1.0, tk.END)
                self.notepad_content_text.insert(tk.END, f"[File no longer available]\n\nPath: {file_path}\n\nFile may have been deleted or the session ended.")
                self.update_status("File not found or was deleted")
                return
            
            # Try to read content, handling locked files
            content = self._read_file_safe(file_path)
            
            # Display content
            self.notepad_content_text.delete(1.0, tk.END)
            if content:
                self.notepad_content_text.insert(tk.END, content)
            else:
                self.notepad_content_text.insert(tk.END, "[File is empty or could not be read]")
            
            # Get and display metadata
            try:
                file_stats = os.stat(file_path)
                metadata = f"""File: {os.path.basename(file_path)}
Full Path: {file_path}
Size: {file_stats.st_size:,} bytes
Created: {datetime.fromtimestamp(file_stats.st_ctime)}
Modified: {datetime.fromtimestamp(file_stats.st_mtime)}
Accessed: {datetime.fromtimestamp(file_stats.st_atime)}
Encoding: UTF-8 (with fallback)
Content Length: {len(content)} characters
Status: UNSAVED/RECOVERY FILE
"""
            except Exception as e:
                metadata = f"Error reading file metadata: {str(e)}"
            
            self.notepad_metadata_text.delete(1.0, tk.END)
            self.notepad_metadata_text.insert(tk.END, metadata)
            
            mode = "npp"  # Always Notepad++
            editor = "Notepad++"
            logger.info(f"Opened {editor} file: {os.path.basename(file_path)}")
            self.update_status(f"Loaded: {os.path.basename(file_path)} ({len(content)} characters)")
            
        except Exception as e:
            logger.error(f"Error opening file: {e}")
            messagebox.showerror("Error", f"Error reading file: {str(e)}")
            self.update_status("Error loading file")
    
    def _read_file_safe(self, file_path: str) -> str:
        """Read file content safely, handling locked files and various encodings."""
        content = ""
        
        # Method 1: Try direct read with UTF-8
        try:
            with open(file_path, 'r', encoding='utf-8', errors='strict') as f:
                content = f.read()
                return content
        except (UnicodeDecodeError, UnicodeError, PermissionError, OSError):
            pass
        
        # Method 2: Try UTF-8 with ignore errors
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                if content:
                    return content
        except (PermissionError, OSError):
            pass
        
        # Method 3: Try alternative encodings
        for encoding in ['latin-1', 'cp1252', 'iso-8859-1', 'ascii']:
            try:
                with open(file_path, 'r', encoding=encoding, errors='ignore') as f:
                    content = f.read()
                    if content:
                        return content
            except (PermissionError, OSError):
                pass
        
        # Method 4: Try reading as binary if file is locked
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
                content = data.decode('utf-8', errors='ignore')
                if content:
                    return content
        except (PermissionError, OSError):
            pass
        
        # Method 5: If file is locked by Notepad, copy it temporarily and read
        if os.path.exists(file_path):
            try:
                temp_copy = os.path.join(os.getenv('TEMP'), f"_notepad_read_{os.path.basename(file_path)}")
                shutil.copy2(file_path, temp_copy)
                
                try:
                    with open(temp_copy, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                except Exception:
                    with open(temp_copy, 'rb') as f:
                        content = f.read().decode('utf-8', errors='ignore')
                
                # Clean up temp copy
                try:
                    os.remove(temp_copy)
                except:
                    pass
                
                if content:
                    return content
            except Exception as e:
                logger.debug(f"Could not create temp copy: {e}")
        
        # Method 6: Try with retry logic for locked files
        import time
        for attempt in range(3):
            try:
                with open(file_path, 'rb') as f:
                    content = f.read().decode('utf-8', errors='ignore')
                    if content:
                        return content
            except OSError:
                if attempt < 2:
                    time.sleep(0.1)  # Wait a bit and retry
                    continue
                pass
        
        return content
    

    
    def fetch_and_display(self, browser: str, profile_combo: ttk.Combobox, data_type: str):
        """Fetch and display browser data."""
        profile = profile_combo.get()
        if not profile:
            messagebox.showwarning("Warning", "Please select a profile first.")
            return
        
        self.update_status(f"Fetching {data_type} from {browser} {profile}...")
        self.root.update()
        
        try:
            # Determine database paths
            if browser == "Chrome":
                history_path = os.path.join(BrowserForensics.CHROME_PATH, profile, "History")
                login_path = os.path.join(BrowserForensics.CHROME_PATH, profile, "Login Data")
            else:
                history_path = os.path.join(BrowserForensics.EDGE_PATH, profile, "History")
                login_path = os.path.join(BrowserForensics.EDGE_PATH, profile, "Login Data")
            
            if data_type == "history":
                data = BrowserForensics.fetch_history(browser, profile)
                self.display_history(browser, data)
                # Auto-analyze MFT for history file
                setattr(self, f"{browser.lower()}_history_path", history_path)
                self.auto_analyze_history_mft(browser, history_path)
            elif data_type == "passwords":
                data = BrowserForensics.fetch_passwords(browser, profile)
                self.display_passwords(browser, data)
                # Auto-analyze MFT for password file
                setattr(self, f"{browser.lower()}_login_path", login_path)
                self.auto_analyze_password_mft(browser, login_path)
            elif data_type == "bookmarks":
                # Determine bookmarks path
                if browser == "Chrome":
                    bookmarks_path = os.path.join(BrowserForensics.CHROME_PATH, profile, "Bookmarks")
                else:
                    bookmarks_path = os.path.join(BrowserForensics.EDGE_PATH, profile, "Bookmarks")
                
                data = BrowserForensics.fetch_bookmarks(browser, profile)
                self.display_bookmarks(browser, data)
                # Auto-analyze MFT for bookmarks file
                self.auto_analyze_bookmarks_mft(browser, bookmarks_path)
            
            self.update_status(f"Loaded {len(data)} {data_type} entries")
            logger.info(f"Fetched {len(data)} {data_type} from {browser} {profile}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to fetch {data_type}: {str(e)}")
            logger.error(f"Error fetching {data_type}: {e}")
            self.update_status("Error occurred")
    
    def auto_analyze_password_mft(self, browser: str, login_path: str):
        """Automatically analyze SQLite header for password file."""
        try:
            mft_text = getattr(self, f"{browser.lower()}_mft", None)
            if not mft_text:
                return
            
            if not os.path.exists(login_path):
                return
            
            self.update_status(f"Analyzing password file for {browser}...")
            self.root.update()
            
            # Get file stats
            file_stats = os.stat(login_path)
            
            # Analyze SQLite header only
            sqlite_header = SQLiteAnalyzer.analyze_header(login_path)
            sqlite_header_text = SQLiteAnalyzer.format_header_analysis(sqlite_header)
            
            # Display results
            mft_text.delete(1.0, tk.END)
            mft_text.insert(tk.END, f"=== PASSWORD DATABASE ANALYSIS: {browser} Login Data ===\n\n")
            mft_text.insert(tk.END, f"File: {login_path}\n")
            mft_text.insert(tk.END, f"Size: {file_stats.st_size:,} bytes\n")
            mft_text.insert(tk.END, f"Created: {datetime.fromtimestamp(file_stats.st_ctime)}\n")
            mft_text.insert(tk.END, f"Modified: {datetime.fromtimestamp(file_stats.st_mtime)}\n")
            mft_text.insert(tk.END, f"Accessed: {datetime.fromtimestamp(file_stats.st_atime)}\n\n")
            
            # Add SQLite header analysis
            mft_text.insert(tk.END, sqlite_header_text)
            
            self.update_status(f"Password file analysis complete for {browser}")
            logger.info(f"Auto-analyzed password file for {browser}")
            
        except Exception as e:
            logger.error(f"Error auto-analyzing password file: {e}")
    
    def auto_analyze_history_mft(self, browser: str, file_path: str):
        """Automatically analyze MFT for history file."""
        try:
            mft_text = getattr(self, f"{browser.lower()}_mft", None)
            if not mft_text:
                return
            
            if not os.path.exists(file_path):
                return
            
            self.update_status(f"Analyzing MFT structure for {browser} history...")
            self.root.update()
            
            # Get file stats
            file_stats = os.stat(file_path)
            
            # Analyze MFT
            mft_records = MFTAnalyzer.analyze_file_mft(file_path, max_records=5)
            mft_text_content = MFTAnalyzer.format_mft_analysis(mft_records)
            
            # Display results
            mft_text.delete(1.0, tk.END)
            mft_text.insert(tk.END, f"=== MFT ANALYSIS: {browser} History Database ===\n\n")
            mft_text.insert(tk.END, f"File: {file_path}\n")
            mft_text.insert(tk.END, f"Size: {file_stats.st_size:,} bytes\n")
            mft_text.insert(tk.END, f"Created: {datetime.fromtimestamp(file_stats.st_ctime)}\n")
            mft_text.insert(tk.END, f"Modified: {datetime.fromtimestamp(file_stats.st_mtime)}\n")
            mft_text.insert(tk.END, f"Accessed: {datetime.fromtimestamp(file_stats.st_atime)}\n\n")
            
            mft_text.insert(tk.END, mft_text_content)
            
            # Add hex dump
            mft_text.insert(tk.END, "\n=== HEX DUMP (First 512 bytes) ===\n\n")
            with open(file_path, 'rb') as f:
                data = f.read(512)
                for i in range(0, len(data), 16):
                    hex_values = ' '.join(f"{byte:02x}" for byte in data[i:i+16])
                    ascii_values = ''.join(chr(byte) if 32 <= byte <= 126 else '.' for byte in data[i:i+16])
                    mft_text.insert(tk.END, f"{i:04x}: {hex_values:<48} {ascii_values}\n")
            
            self.update_status(f"MFT analysis complete for {browser} history")
            logger.info(f"Auto-analyzed MFT for {browser} history")
            
        except Exception as e:
            logger.error(f"Error auto-analyzing MFT: {e}")
    
    def auto_analyze_bookmarks_mft(self, browser: str, bookmarks_path: str):
        """Automatically analyze MFT for bookmarks file."""
        try:
            mft_text = getattr(self, f"{browser.lower()}_mft", None)
            if not mft_text:
                return
            
            if not os.path.exists(bookmarks_path):
                return
            
            self.update_status(f"Analyzing MFT structure for {browser} bookmarks...")
            self.root.update()
            
            # Get file stats
            file_stats = os.stat(bookmarks_path)
            
            # Analyze MFT
            mft_records = MFTAnalyzer.analyze_file_mft(bookmarks_path, max_records=5)
            mft_text_content = MFTAnalyzer.format_mft_analysis(mft_records)
            
            # Display results
            mft_text.delete(1.0, tk.END)
            mft_text.insert(tk.END, f"=== MFT ANALYSIS: {browser} Bookmarks File ===\n\n")
            mft_text.insert(tk.END, f"File: {bookmarks_path}\n")
            mft_text.insert(tk.END, f"Size: {file_stats.st_size:,} bytes\n")
            mft_text.insert(tk.END, f"Created: {datetime.fromtimestamp(file_stats.st_ctime)}\n")
            mft_text.insert(tk.END, f"Modified: {datetime.fromtimestamp(file_stats.st_mtime)}\n")
            mft_text.insert(tk.END, f"Accessed: {datetime.fromtimestamp(file_stats.st_atime)}\n\n")
            
            mft_text.insert(tk.END, mft_text_content)
            
            # Add hex dump
            mft_text.insert(tk.END, "\n=== HEX DUMP (First 512 bytes) ===\n\n")
            with open(bookmarks_path, 'rb') as f:
                data = f.read(512)
                for i in range(0, len(data), 16):
                    hex_values = ' '.join(f"{byte:02x}" for byte in data[i:i+16])
                    ascii_values = ''.join(chr(byte) if 32 <= byte <= 126 else '.' for byte in data[i:i+16])
                    mft_text.insert(tk.END, f"{i:04x}: {hex_values:<48} {ascii_values}\n")
            
            self.update_status(f"MFT analysis complete for {browser} bookmarks")
            logger.info(f"Auto-analyzed MFT for {browser} bookmarks")
            
        except Exception as e:
            logger.error(f"Error auto-analyzing bookmarks MFT: {e}")
    
    def display_history(self, browser: str, data: List[Tuple]):
        """Display history data."""
        text_widget = getattr(self, f"{browser.lower()}_text")
        tree_widget = getattr(self, f"{browser.lower()}_tree")
        
        # Store data
        setattr(self, f"{browser.lower()}_data", data)
        
        # Clear previous
        text_widget.delete(1.0, tk.END)
        tree_widget.delete(*tree_widget.get_children())
        
        # Setup tree columns
        tree_widget["columns"] = ("URL", "Title", "Visits", "Last Visit", "Typed")
        tree_widget.column("#0", width=0, stretch=tk.NO)
        tree_widget.column("URL", width=400)
        tree_widget.column("Title", width=300)
        tree_widget.column("Visits", width=80)
        tree_widget.column("Last Visit", width=180)
        tree_widget.column("Typed", width=80)
        
        for col in tree_widget["columns"]:
            tree_widget.heading(col, text=col)
        
        # Display data
        text_widget.insert(tk.END, f"=== BROWSER HISTORY ({len(data)} entries) ===\n\n")
        
        for idx, (url, title, visits, last_visit, typed) in enumerate(data, 1):
            # Text view
            text_widget.insert(tk.END, f"[{idx}] {title}\n")
            text_widget.insert(tk.END, f"    URL: {url}\n")
            text_widget.insert(tk.END, f"    Visits: {visits} | Typed: {typed} | Last: {last_visit}\n\n")
            
            # Tree view
            tree_widget.insert("", "end", values=(
                url,
                title,
                visits,
                str(last_visit) if last_visit else "Unknown",
                typed
            ))
    
    def display_passwords(self, browser: str, data: List[Tuple]):
        """Display password data."""
        text_widget = getattr(self, f"{browser.lower()}_text")
        tree_widget = getattr(self, f"{browser.lower()}_tree")
        
        # Store data
        setattr(self, f"{browser.lower()}_data", data)
        
        # Clear previous
        text_widget.delete(1.0, tk.END)
        tree_widget.delete(*tree_widget.get_children())
        
        # Setup tree columns
        tree_widget["columns"] = ("Website", "Username", "Password", "Created", "Last Used")
        tree_widget.column("#0", width=0, stretch=tk.NO)
        tree_widget.column("Website", width=350)
        tree_widget.column("Username", width=200)
        tree_widget.column("Password", width=200)
        tree_widget.column("Created", width=180)
        tree_widget.column("Last Used", width=180)
        
        for col in tree_widget["columns"]:
            tree_widget.heading(col, text=col)
        
        # Display data
        text_widget.insert(tk.END, f"=== STORED PASSWORDS ({len(data)} entries) ===\n\n")
        text_widget.insert(tk.END, "⚠️ WARNING: Handle sensitive data responsibly!\n\n")
        
        for idx, (origin, username, password, created, last_used) in enumerate(data, 1):
            # Text view - Show actual passwords
            text_widget.insert(tk.END, f"[{idx}] {origin}\n")
            text_widget.insert(tk.END, f"    Username: {username}\n")
            text_widget.insert(tk.END, f"    Password: {password if password else '[None]'}\n")
            text_widget.insert(tk.END, f"    Created: {created} | Last Used: {last_used}\n\n")
            
            # Tree view
            tree_widget.insert("", "end", values=(
                origin,
                username,
                password,
                str(created) if created else "Unknown",
                str(last_used) if last_used else "Unknown"
            ))
    
    def display_bookmarks(self, browser: str, data: List[Tuple]):
        """Display bookmark data."""
        text_widget = getattr(self, f"{browser.lower()}_text")
        tree_widget = getattr(self, f"{browser.lower()}_tree")
        
        # Store data
        setattr(self, f"{browser.lower()}_data", data)
        
        # Clear previous
        text_widget.delete(1.0, tk.END)
        tree_widget.delete(*tree_widget.get_children())
        
        # Setup tree columns
        tree_widget["columns"] = ("Name", "URL", "Folder", "Added")
        tree_widget.column("#0", width=0, stretch=tk.NO)
        tree_widget.column("Name", width=300)
        tree_widget.column("URL", width=400)
        tree_widget.column("Folder", width=200)
        tree_widget.column("Added", width=180)
        
        for col in tree_widget["columns"]:
            tree_widget.heading(col, text=col)
        
        # Display data
        text_widget.insert(tk.END, f"=== BOOKMARKS ({len(data)} entries) ===\n\n")
        
        for idx, (name, url, folder, date_added) in enumerate(data, 1):
            # Convert timestamp safely
            date_str = "Unknown"
            if date_added and isinstance(date_added, (int, float)) and date_added > 0:
                try:
                    date_obj = datetime(1601, 1, 1) + timedelta(microseconds=int(date_added))
                    date_str = str(date_obj)
                except (ValueError, OverflowError, TypeError):
                    date_str = "Invalid Date"
            
            # Text view
            text_widget.insert(tk.END, f"[{idx}] {name}\n")
            text_widget.insert(tk.END, f"    URL: {url}\n")
            text_widget.insert(tk.END, f"    Folder: {folder} | Added: {date_str}\n\n")
            
            # Tree view
            tree_widget.insert("", "end", values=(name, url, folder, date_str))
    

    
    def search_results(self, browser: str, query: str):
        """Search through current results."""
        if not query:
            return
        
        data = getattr(self, f"{browser.lower()}_data", [])
        if not data:
            messagebox.showinfo("Info", "No data to search. Please fetch data first.")
            return
        
        query_lower = query.lower()
        filtered = [item for item in data if any(query_lower in str(field).lower() for field in item)]
        
        if not filtered:
            messagebox.showinfo("Search", f"No results found for: {query}")
        else:
            messagebox.showinfo("Search", f"Found {len(filtered)} results for: {query}")
            # You could implement a separate display for filtered results here
    
    def export_results(self):
        """Export current results to file."""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("CSV files", "*.csv"), ("All files", "*.*")]
        )
        
        if not file_path:
            return
        
        try:
            # Get active tab
            current_tab = self.notebook.index(self.notebook.select())
            tab_text = self.notebook.tab(current_tab, "text").strip()
            
            if tab_text in ["Chrome", "Edge"]:
                browser = tab_text.lower()
                text_widget = getattr(self, f"{browser}_text")
                content = text_widget.get(1.0, tk.END)
                
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(content)
                
                messagebox.showinfo("Export", f"Results exported to:\n{file_path}")
                logger.info(f"Exported results to: {file_path}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export: {str(e)}")
            logger.error(f"Export error: {e}")
    
    def clear_all(self):
        """Clear all results."""
        if messagebox.askyesno("Clear All", "Clear all displayed results?"):
            for browser in ["chrome", "edge"]:
                if hasattr(self, f"{browser}_text"):
                    getattr(self, f"{browser}_text").delete(1.0, tk.END)
                if hasattr(self, f"{browser}_tree"):
                    getattr(self, f"{browser}_tree").delete(*getattr(self, f"{browser}_tree").get_children())
            
            self.update_status("Cleared all results")
    
    def view_log(self):
        """Open log file."""
        log_file = "forensic_analyzer.log"
        if os.path.exists(log_file):
            os.startfile(log_file)
        else:
            messagebox.showinfo("Log", "No log file found.")
    
    def show_about(self):
        """Show about dialog."""
        about_text = """
Professional Browser Forensic Analyzer v2.1

Features:
• Browser History Recovery (Chrome/Edge)
• Password Extraction & Decryption with v20 Detection
• Bookmark Analysis with MFT Timestamps
• MFT (Master File Table) Analysis
• Notepad++ Unsaved Files Recovery
• Modern GUI with Search & Export

Note: Chrome v20 App-Bound Encryption is detected
but cannot be decrypted (industry best practice)

Developed for Digital Forensics Research
        """
        messagebox.showinfo("About", about_text)
    
    def update_status(self, message: str):
        """Update status bar."""
        self.status_bar.config(text=message)
        self.root.update()
    
    def run(self):
        """Start the GUI."""
        self.root.mainloop()


def main():
    """Main entry point."""
    try:
        app = ForensicGUI()
        app.run()
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        messagebox.showerror("Fatal Error", f"Application crashed:\n{str(e)}")


if __name__ == "__main__":
    main()
