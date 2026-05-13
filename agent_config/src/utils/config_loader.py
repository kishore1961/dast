## config_loader.py

"""
config_loader.py - Load and parse settings.yaml with environment variable substitution
"""

import os
import yaml
from typing import Dict, Any


class ConfigLoader:
    """Load and parse settings.yaml configuration file"""
    
    def __init__(self, config_path: str = "config/settings.yaml"):
        """
        Initialize config loader
        
        Args:
            config_path: Path to settings.yaml file
        """
        self.config_path = config_path
        self.config = None
    
    def load(self) -> Dict[str, Any]:
        """
        Load settings.yaml and substitute environment variables
        
        Returns:
            Dictionary containing all configuration
            
        Raises:
            FileNotFoundError: If settings.yaml not found
            yaml.YAMLError: If YAML parsing fails
        """
        if not os.path.exists(self.config_path):
            raise FileNotFoundError(f"Configuration file not found: {self.config_path}")
        
        with open(self.config_path, 'r') as f:
            content = f.read()
        
        # Substitute environment variables
        content = self._substitute_env_vars(content)
        
        # Parse YAML
        self.config = yaml.safe_load(content)
        
        if not self.config:
            raise ValueError("Configuration file is empty")
        
        return self.config
    
    @staticmethod
    def _substitute_env_vars(content: str) -> str:
        """
        Replace ${VAR_NAME} with environment variable values
        
        Args:
            content: YAML content with ${VAR} placeholders
            
        Returns:
            Content with environment variables substituted
        """
        import re
        
        pattern = r'\$\{([^}]+)\}'
        
        def replace_var(match):
            var_name = match.group(1)
            return os.environ.get(var_name, match.group(0))
        
        return re.sub(pattern, replace_var, content)
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get value from config by dot-notation key
        
        Args:
            key: Key to get (e.g., "llms.claude.keys")
            default: Default value if key not found
            
        Returns:
            Configuration value
        """
        if not self.config:
            self.load()
        
        keys = key.split('.')
        value = self.config
        
        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
                if value is None:
                    return default
            else:
                return default
        
        return value
    
    def get_llm_config(self, llm_name: str) -> Dict[str, Any]:
        """
        Get configuration for specific LLM
        
        Args:
            llm_name: Name of LLM (e.g., "claude")
            
        Returns:
            LLM configuration dictionary
            
        Raises:
            KeyError: If LLM not found in config
        """
        if not self.config:
            self.load()
        
        try:
            return self.config['llms'][llm_name]
        except KeyError:
            raise KeyError(f"LLM '{llm_name}' not found in configuration")


def load_config(config_path: str = "config/settings.yaml") -> ConfigLoader:
    """
    Convenience function to load configuration
    
    Args:
        config_path: Path to settings.yaml
        
    Returns:
        ConfigLoader instance with loaded config
    """
    loader = ConfigLoader(config_path)
    loader.load()
    return loader