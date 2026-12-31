import os
from flask import redirect, request
from flask_appbuilder.security.manager import AUTH_OAUTH
from superset.security import SupersetSecurityManager
import logging

# Auth0 role -> Superset roles. Applied at every login (AUTH_ROLES_SYNC_AT_LOGIN below), so a role
# removed in Auth0 is removed here too.
AUTH_ROLES_MAPPING = {
    "ADMINISTRATOR": ["Alpha", "sql_lab", "LAMBETH_TECHAID"],
    "METRICS_USER": ["Gamma", "sql_lab", "LAMBETH_TECHAID"],
    "METRICS_ADMIN": ["Admin", "Alpha","sql_lab", "LAMBETH_TECHAID"]
}    
logger = logging.getLogger('auth0_login')

# See https://superset.apache.org/docs/security/
# FAB: Flask AppBuilder
#
# Admin
# Admins have all possible rights, including granting or revoking rights from other users and altering other people’s slices and dashboards.
#
# Alpha
# Alpha users have access to all data sources, but they cannot grant or revoke access from other users. They are also limited to altering the objects that they own. Alpha users can add and alter data sources.
#
# Gamma
# Gamma users have limited access. They can only consume data coming from data sources they have been given access to through another complementary role. They only have access to view the slices and dashboards made from data sources that they have access to. Currently Gamma users are not able to alter or add data sources. We assume that they are mostly content consumers, though they can create slices and dashboards.
#
# Also note that when Gamma users look at the dashboards and slices list view, they will only see the objects that they have access to.

class CustomSsoSecurityManager(SupersetSecurityManager):
    def oauth_user_info(self, provider, response=None):
        if provider == 'auth0':
            res = self.oauth_remotes[provider].get('https://techaid-auth.eu.auth0.com/userinfo')
            if res.status_code != 200:
                logger.error('Failed to obtain user info: %s', res.status_code)
                return {}
            me = res.json()
            return {
                'username' : me.get('email'),
                'name' : me.get('name') or me.get('nickname'),
                'email' : me.get('email'),
                'given_name': me.get('name') or me.get('nickname'),
                'first_name': 'Community',
                'last_name': 'TechAid',
                'avatar_url': me.get('picture'),
                'role_keys': me.get('https://communitytechaid.org.uk/roles') or []
            }
        return {}


CUSTOM_SECURITY_MANAGER = CustomSsoSecurityManager

ROW_LIMIT = 5000
SECRET_KEY = os.environ['SECRET_KEY']
SQLALCHEMY_DATABASE_URI = 'postgresql://'+os.environ['POSTGRES_USER']+':'+os.environ['POSTGRES_PASSWORD']+'@'+os.environ['POSTGRES_URL']
AUTH_USER_REGISTRATION = True
AUTH_ROLES_SYNC_AT_LOGIN = True
PREFERRED_URL_SCHEME = 'https'
ENABLE_PROXY_FIX = True
SESSION_COOKIE_SECURE = True

AUTH_TYPE = AUTH_OAUTH
OAUTH_PROVIDERS = [{
'name':'auth0',
'token_key': 'access_token',
'icon':'fa-google',
'remote_app': {
  'client_id': os.environ['CLIENT_ID'],
  'client_secret': os.environ['CLIENT_SECRET'],
  'client_kwargs': {
    'scope': 'openid email profile'
  },
'request_token_url': None,
'base_url': 'https://techaid-auth.eu.auth0.com/',
'access_token_url': 'https://techaid-auth.eu.auth0.com/oauth/token',
'authorize_url': 'https://techaid-auth.eu.auth0.com/authorize',
'access_token_method':'POST',
'server_metadata_url':'https://techaid-auth.eu.auth0.com/.well-known/openid-configuration'
}
}]

TALISMAN_CONFIG = {
    "content_security_policy": {
        "base-uri": ["'self'"],
        "default-src": ["'self'"],
        "img-src": [
            "'self'",
            "blob:",
            "data:",
            "https://apachesuperset.gateway.scarf.sh",
            "https://static.scarf.sh/",
            "https://www.gravatar.com/"
        ],
        "worker-src": ["'self'", "blob:"],
        "connect-src": [
            "'self'",
            "https://api.mapbox.com",
            "https://events.mapbox.com",
            "https://tile.openstreetmap.org",
        ],
        "object-src": "'none'",
        "style-src": [
            "'self'",
            "'unsafe-inline'",
        ],
        "script-src": ["'self'", "'strict-dynamic'"],
    },
    "content_security_policy_nonce_in": ["script-src"],
    "force_https": False,
    "session_cookie_secure": True,
}


def redirect_old_sqllab_address(app):
    """Superset 6 moved SQL Lab from /superset/sqllab/ to /sqllab/. Keep old bookmarks working."""
    @app.route('/superset/sqllab/')
    def old_sqllab_address():
        query = request.query_string.decode()
        return redirect('/sqllab/' + ('?' + query if query else ''))


FLASK_APP_MUTATOR = redirect_old_sqllab_address
