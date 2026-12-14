"""
Microsoft Graph API 用户检索模块
用于从Microsoft 365租户中检索用户信息
"""
import requests
import json
from flask import current_app, session
from typing import List, Dict, Optional
import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from timezone_utils import get_beijing_time_naive


class MSGraphAPIError(Exception):
    """Microsoft Graph API 错误"""
    pass


class MSGraphUserSearch:
    """Microsoft Graph API 用户搜索类"""
    
    def __init__(self, tenant_id: str, client_id: str, client_secret: str):
        """
        初始化Microsoft Graph API客户端
        
        Args:
            tenant_id: Azure AD租户ID
            client_id: 应用程序客户端ID
            client_secret: 应用程序客户端密钥
        """
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.access_token = None
        self.token_expires_at = None
        
        # Microsoft Graph API 端点
        self.auth_url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
        self.graph_url = "https://graph.microsoft.com/v1.0"
    
    def get_access_token(self) -> str:
        """
        获取访问令牌
        
        Returns:
            str: 访问令牌
        """
        # 检查现有令牌是否仍然有效
        if self.access_token and self.token_expires_at:
            from datetime import datetime
            if datetime.now() < self.token_expires_at:
                return self.access_token
        
        # 请求新的访问令牌
        token_data = {
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'scope': 'https://graph.microsoft.com/.default',
            'grant_type': 'client_credentials'
        }
        
        try:
            response = requests.post(self.auth_url, data=token_data, timeout=15)
            response.raise_for_status()
            
            token_info = response.json()
            self.access_token = token_info['access_token']
            
            # 计算令牌过期时间（提前5分钟刷新）
            expires_in = token_info.get('expires_in', 3600)
            from datetime import datetime, timedelta
            self.token_expires_at = datetime.now() + timedelta(seconds=expires_in - 300)
            
            return self.access_token
            
        except requests.exceptions.RequestException as e:
            raise MSGraphAPIError(f"获取访问令牌失败: {str(e)}")
        except KeyError as e:
            raise MSGraphAPIError(f"访问令牌响应格式错误: {str(e)}")
    
    def search_users(self, query: str, max_results: int = 10) -> List[Dict]:
        """
        搜索用户 - 使用分页获取所有用户进行搜索
        
        Args:
            query: 搜索查询（用户名、显示名称或邮箱）
            max_results: 最大结果数量
            
        Returns:
            List[Dict]: 用户信息列表
        """
        if not query or len(query.strip()) < 2:
            return []
        
        access_token = self.get_access_token()
        query_lower = query.strip().lower()
        matching_users = []
        
        # 使用分页获取所有用户
        search_url = f"{self.graph_url}/users"
        params = {
            '$select': 'id,displayName,mail,userPrincipalName,jobTitle,department,officeLocation,businessPhones',
            '$top': 999  # 每次获取999个用户
        }
        
        headers = {
            'Authorization': f'Bearer {access_token}',
            'Content-Type': 'application/json'
        }
        
        try:
            page_count = 0
            max_pages = 10  # 最多搜索10页，即9990个用户
            
            while len(matching_users) < max_results and page_count < max_pages:
                response = requests.get(search_url, params=params, headers=headers, timeout=15)
                response.raise_for_status()
                
                data = response.json()
                users = data.get('value', [])
                
                if not users:
                    break
                
                # 在当前页中搜索匹配的用户
                for user in users:
                    display_name = (user.get('displayName') or '').lower()
                    user_principal_name = (user.get('userPrincipalName') or '').lower()
                    mail = (user.get('mail') or '').lower()
                    
                    # 检查是否匹配搜索条件
                    if (query_lower in display_name or 
                        query_lower in user_principal_name or 
                        query_lower in mail):
                        matching_users.append(user)
                        
                    # 如果找到足够的匹配用户，停止搜索
                    if len(matching_users) >= max_results:
                        break
                
                # 检查是否有下一页
                next_link = data.get('@odata.nextLink')
                if not next_link:
                    break
                
                # 更新URL为下一页
                search_url = next_link
                params = {}  # 下一页URL已经包含了所有参数
                page_count += 1
            
            # 格式化用户信息
            formatted_users = []
            for user in matching_users[:max_results]:
                formatted_user = {
                    'id': user.get('id'),
                    'displayName': user.get('displayName', ''),
                    'email': user.get('mail') or user.get('userPrincipalName', ''),
                    'mail': user.get('mail', ''),
                    'userPrincipalName': user.get('userPrincipalName', ''),
                    'jobTitle': user.get('jobTitle', ''),
                    'department': user.get('department', ''),
                    'officeLocation': user.get('officeLocation', ''),
                    'businessPhones': user.get('businessPhones', []),
                    'searchText': f"{user.get('displayName', '')} ({user.get('mail') or user.get('userPrincipalName', '')})"
                }
                formatted_users.append(formatted_user)
            
            return formatted_users
            
        except requests.exceptions.RequestException as e:
            raise MSGraphAPIError(f"搜索用户失败: {str(e)}")
        except KeyError as e:
            raise MSGraphAPIError(f"用户搜索结果格式错误: {str(e)}")
    
    def _fallback_search_users(self, query: str, max_results: int = 10) -> List[Dict]:
        """
        回退搜索方法：获取更多用户进行本地搜索
        """
        access_token = self.get_access_token()
        
        # 构建搜索URL
        search_url = f"{self.graph_url}/users"
        
        # 获取更多用户进行本地搜索
        params = {
            '$select': 'id,displayName,mail,userPrincipalName,jobTitle,department,officeLocation,businessPhones',
            '$top': 1000  # 获取更多用户
        }
        
        headers = {
            'Authorization': f'Bearer {access_token}',
            'Content-Type': 'application/json'
        }
        
        try:
            response = requests.get(search_url, params=params, headers=headers, timeout=15)
            response.raise_for_status()
            
            data = response.json()
            all_users = data.get('value', [])
            
            # 本地搜索匹配的用户
            query_lower = query.strip().lower()
            matching_users = []
            
            for user in all_users:
                display_name = (user.get('displayName') or '').lower()
                user_principal_name = (user.get('userPrincipalName') or '').lower()
                mail = (user.get('mail') or '').lower()
                
                # 检查是否匹配搜索条件
                if (query_lower in display_name or 
                    query_lower in user_principal_name or 
                    query_lower in mail):
                    matching_users.append(user)
                    
                # 如果找到足够的匹配用户，停止搜索
                if len(matching_users) >= max_results:
                    break
            
            # 格式化用户信息
            formatted_users = []
            for user in matching_users:
                formatted_user = {
                    'id': user.get('id'),
                    'displayName': user.get('displayName', ''),
                    'email': user.get('mail') or user.get('userPrincipalName', ''),
                    'mail': user.get('mail', ''),
                    'userPrincipalName': user.get('userPrincipalName', ''),
                    'jobTitle': user.get('jobTitle', ''),
                    'department': user.get('department', ''),
                    'officeLocation': user.get('officeLocation', ''),
                    'businessPhones': user.get('businessPhones', []),
                    'searchText': f"{user.get('displayName', '')} ({user.get('mail') or user.get('userPrincipalName', '')})"
                }
                formatted_users.append(formatted_user)
            
            return formatted_users
            
        except requests.exceptions.RequestException as e:
            raise MSGraphAPIError(f"搜索用户失败: {str(e)}")
        except KeyError as e:
            raise MSGraphAPIError(f"用户搜索结果格式错误: {str(e)}")
    
    def get_user_by_id(self, user_id: str) -> Optional[Dict]:
        """
        根据用户ID获取用户详细信息
        
        Args:
            user_id: 用户ID
            
        Returns:
            Optional[Dict]: 用户信息，如果未找到则返回None
        """
        access_token = self.get_access_token()
        
        user_url = f"{self.graph_url}/users/{user_id}"
        
        headers = {
            'Authorization': f'Bearer {access_token}',
            'Content-Type': 'application/json'
        }
        
        try:
            response = requests.get(user_url, headers=headers, timeout=15)
            response.raise_for_status()
            
            user = response.json()
            
            return {
                'id': user.get('id'),
                'displayName': user.get('displayName', ''),
                'email': user.get('mail') or user.get('userPrincipalName', ''),
                'userPrincipalName': user.get('userPrincipalName', ''),
                'jobTitle': user.get('jobTitle', ''),
                'department': user.get('department', ''),
                'officeLocation': user.get('officeLocation', ''),
                'phone': user.get('businessPhones', [None])[0] if user.get('businessPhones') else None
            }
            
        except requests.exceptions.RequestException as e:
            if e.response and e.response.status_code == 404:
                return None
            raise MSGraphAPIError(f"获取用户信息失败: {str(e)}")
        except KeyError as e:
            raise MSGraphAPIError(f"用户信息格式错误: {str(e)}")


def get_ms_graph_client() -> Optional[MSGraphUserSearch]:
    """
    获取Microsoft Graph API客户端实例
    优先使用Graph API配置，如果没有则回退到SSO配置
    
    Returns:
        Optional[MSGraphUserSearch]: 客户端实例，如果配置不完整则返回None
    """
    try:
        # 优先使用Graph API配置
        from models import GraphAPIConfig
        
        graph_config = GraphAPIConfig.get_active_config()
        if graph_config and graph_config.is_configured() and graph_config.is_enabled:
            current_app.logger.debug(f"使用Graph API配置: {graph_config.name}")
            return MSGraphUserSearch(
                graph_config.tenant_id,
                graph_config.client_id,
                graph_config.client_secret
            )
        
        # 回退到SSO配置（保持向后兼容）
        from models import SSOConfig
        
        sso_config = SSOConfig.query.filter_by(
            provider='microsoft365',
            is_enabled=True
        ).first()
        
        if not sso_config:
            current_app.logger.debug("未找到启用的Microsoft 365 SSO配置")
            return None
        
        # 检查必要的配置字段
        if not sso_config.client_id or not sso_config.client_secret:
            current_app.logger.warning("Microsoft 365 SSO配置缺少client_id或client_secret")
            return None
        
        # 从entity_id中提取租户ID（如果entity_id是完整的URL）
        tenant_id = None
        if sso_config.entity_id:
            # 尝试从entity_id中提取租户ID
            # entity_id格式可能是: https://sts.windows.net/{tenant-id}/
            import re
            tenant_match = re.search(r'https://sts\.windows\.net/([^/]+)/', sso_config.entity_id)
            if tenant_match:
                tenant_id = tenant_match.group(1)
        
        # 如果无法从entity_id提取，尝试从其他字段或使用默认值
        if not tenant_id:
            # 可以从field_mapping中获取，或者使用环境变量作为备选
            field_mapping = sso_config.get_field_mapping()
            tenant_id = field_mapping.get('tenant_id')
            
            # 如果还是没有，尝试从环境变量获取
            if not tenant_id:
                import os
                tenant_id = os.getenv('AZURE_TENANT_ID')
        
        if not tenant_id:
            current_app.logger.warning("无法获取Azure租户ID，请检查SSO配置或设置AZURE_TENANT_ID环境变量")
            return None
        
        current_app.logger.debug("使用SSO配置作为Graph API配置的回退方案")
        return MSGraphUserSearch(
            tenant_id,
            sso_config.client_id,
            sso_config.client_secret
        )
        
    except Exception as e:
        current_app.logger.error(f"创建Microsoft Graph客户端失败: {str(e)}")
        return None


def search_azure_users(query: str, max_results: int = 10) -> List[Dict]:
    """
    搜索Azure AD用户（便捷函数）
    
    Args:
        query: 搜索查询
        max_results: 最大结果数量
        
    Returns:
        List[Dict]: 用户信息列表
    """
    try:
        client = get_ms_graph_client()
        if not client:
            return []
        
        return client.search_users(query, max_results)
        
    except MSGraphAPIError as e:
        current_app.logger.error(f"搜索Azure用户失败: {str(e)}")
        return []
    except Exception as e:
        current_app.logger.error(f"搜索Azure用户时发生未知错误: {str(e)}")
        return []
