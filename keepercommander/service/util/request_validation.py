#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2024 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

from typing import Optional, Tuple, Dict, Any
from flask import request, jsonify
from werkzeug.exceptions import BadRequest
import html
import tempfile
import os
import json
import re
import shlex
import shutil
from ..decorators.logging import logger, sanitize_command_fields
from .verified_command import Verifycommand


class RequestValidator:
    """Shared validation utilities for API requests."""
    
    @staticmethod
    def validate_and_escape_command(request_data: Dict[str, Any]) -> Tuple[Optional[str], Optional[Tuple]]:
        """Validate and escape command from request data.
        
        Args:
            request_data: The request JSON data
            
        Returns:
            Tuple of (escaped_command, error_response) where error_response is None on success
        """
        if not request_data:
            logger.info("Request validation failed: No JSON data provided")
            return None, (jsonify({"status": "error", "error": "No JSON data provided"}), 400)
        
        command = request_data.get("command")
        if not command:
            logger.info("Request validation failed: Missing required field 'command' or incorrect field name")
            return None, (jsonify({"status": "error", "error": "Missing required field \"command\" or incorrect field name"}), 400)
        
        if not isinstance(command, str):
            logger.warning("Request validation failed: Command must be a string")
            return None, (jsonify({"status": "error", "error": "Command must be a string"}), 400)
            
        # Escape HTML to prevent XSS
        escaped_command = html.escape(command)
        logger.debug(f"Command validated and escaped: {sanitize_command_fields(escaped_command)}")
        return escaped_command, None

    @staticmethod
    def validate_pam_filedata_paths(request_data: Dict[str, Any], command: str) -> Optional[str]:
        """Reject host file references embedded in Service Mode PAM FILEDATA requests (pam project import / extend /
        update). The commands skip such entries themselves too (pam_import/service_files.py, same rule)."""
        if (
                not isinstance(request_data, dict)
                or "FILEDATA" not in command
                or "filedata" not in request_data):
            return None

        try:
            # The caller passes the HTML-escaped command; check the text the executor runs.
            command_tokens = Verifycommand.tokenize_service_command(html.unescape(command))
        except ValueError:
            # Command syntax validation will report malformed commands later.
            return None

        if not Verifycommand._is_pam_project_filename_cmd(command_tokens):
            return None

        def contains_file_path(data: Any) -> bool:
            if isinstance(data, dict):
                for key, value in data.items():
                    if str(key).lower() in ("attachments", "scripts"):
                        entries = value if isinstance(value, list) else [value]
                        for entry in entries:
                            if isinstance(entry, str) and entry.strip():
                                return True
                            if isinstance(entry, dict):
                                file_path = entry.get("file")
                                if isinstance(file_path, str) and file_path.strip():
                                    return True
                                if contains_file_path(entry):
                                    return True
                    elif contains_file_path(value):
                        return True
            elif isinstance(data, list):
                return any(contains_file_path(item) for item in data)
            return False

        if contains_file_path(request_data.get("filedata")):
            return (
                'Local attachment and script paths are not permitted in '
                'Service Mode PAM FILEDATA imports'
            )
        return None
    
    @staticmethod
    def process_file_data(request_data: Dict[str, Any], command: str) -> Tuple[str, list]:
        """Process filedata in request and create temporary files, substituting FILEDATA placeholders.
        
        Args:
            request_data: The request JSON data
            command: The command string to process
            
        Returns:
            Tuple of (processed_command, temp_file_paths)
        """
        temp_files = []
        processed_command = command
        
        # Check if command contains FILEDATA placeholder and request has filedata
        if "FILEDATA" in command and "filedata" in request_data:
            filedata = request_data.get("filedata")
            if not isinstance(filedata, (dict, list)):
                logger.warning("filedata must be a JSON object or array")
                return processed_command, temp_files
            
            request_temp_dir = None
            try:
                request_temp_dir = tempfile.mkdtemp(prefix='keeper_svc_')
                with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False,
                                                  encoding='utf-8', dir=request_temp_dir) as temp_file:
                    json.dump(filedata, temp_file, indent=2)
                    temp_file_path = temp_file.name
                    temp_files.append(temp_file_path)
                    
                    # Replace the entire FILEDATA token with a quoted path.
                    # Reusing the caller's quotes would break when the
                    # generated path itself contains a single quote.
                    file_param_pattern = (
                        r'(--filename[=\s]+)(?P<quote>["\']?)FILEDATA(?P=quote)'
                    )

                    def replace_filename_placeholder(match):
                        prefix = match.group(1)
                        return f'{prefix}{shlex.quote(temp_file_path)}'

                    processed_command = re.sub(
                        file_param_pattern,
                        replace_filename_placeholder,
                        processed_command,
                    )

                    # Also handle positional FILEDATA (including a quoted
                    # placeholder), replacing its original quoting entirely.
                    standalone_pattern = r'(?P<quote>["\']?)\bFILEDATA\b(?P=quote)'

                    def replace_standalone_placeholder(match):
                        return shlex.quote(temp_file_path)

                    processed_command = re.sub(
                        standalone_pattern,
                        replace_standalone_placeholder,
                        processed_command,
                    )
                    
                    logger.debug(f"Created temporary file {temp_file_path} for filedata")
                    
            except Exception as e:
                logger.error(f"Error creating temporary file for filedata: {e}")
                if request_temp_dir:
                    try:
                        shutil.rmtree(request_temp_dir)
                        logger.debug(f"Cleaned up request temp directory: {request_temp_dir}")
                    except Exception as cleanup_error:
                        logger.warning(f"Failed to clean up request temp directory {request_temp_dir}: {cleanup_error}")
                return command, []
        
        return processed_command, temp_files
    
    @staticmethod
    def cleanup_temp_files(temp_files: list) -> None:
        """Clean up temporary files and their parent per-request directories.

        Args:
            temp_files: List of temporary file paths to clean up
        """
        parent_dirs = set()
        for temp_path in temp_files:
            try:
                if os.path.exists(temp_path):
                    os.unlink(temp_path)
                    logger.debug(f"Cleaned up temporary file: {temp_path}")
            except Exception as e:
                logger.warning(f"Failed to clean up temporary file {temp_path}: {e}")
            parent_dirs.add(os.path.dirname(temp_path))

        # Remove parent directories (each file has one dedicated per-request directory)
        for parent_dir in parent_dirs:
            try:
                if os.path.exists(parent_dir):
                    shutil.rmtree(parent_dir)
                    logger.debug(f"Cleaned up request temp directory: {parent_dir}")
            except Exception as e:
                logger.warning(f"Failed to clean up request temp directory {parent_dir}: {e}")
    
    @staticmethod
    def validate_request_json() -> Optional[Tuple]:
        """Validate that request contains valid JSON.
        
        Returns:
            Error response tuple if validation fails, None if valid
        """
        if not request.is_json:
            logger.info("Request validation failed: Content-Type must be application/json")
            return jsonify({"status": "error", "error": "Content-Type must be application/json"}), 400
        
        try:
            json_data = request.get_json(force=True, silent=False)
            if not json_data:
                logger.info("Request validation failed: Invalid or empty JSON")
                return jsonify({"status": "error", "error": "Invalid or empty JSON"}), 400
        except (BadRequest, ValueError) as e:
            # The parser's message can include a payload excerpt - log it, don't echo it back.
            logger.warning(f"Request validation failed: JSON parsing error - {e}")
            return jsonify({"status": "error", "error": "Invalid JSON format"}), 400

        return None
