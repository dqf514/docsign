"""
时区工具模块
用于处理系统时间显示，统一使用北京时间
"""
import pytz
from datetime import datetime


# 北京时区
BEIJING_TZ = pytz.timezone('Asia/Shanghai')


def get_beijing_time():
    """
    获取当前北京时间
    返回带时区信息的datetime对象
    """
    return datetime.now(BEIJING_TZ)


def get_beijing_time_naive():
    """
    获取当前北京时间（不带时区信息）
    返回naive datetime对象，用于数据库存储
    """
    return datetime.now(BEIJING_TZ).replace(tzinfo=None)


def format_beijing_time(dt=None, format_str='%Y-%m-%d %H:%M:%S'):
    """
    格式化北京时间为字符串
    
    Args:
        dt: datetime对象，如果为None则使用当前时间
        format_str: 格式化字符串
    
    Returns:
        格式化后的时间字符串
    """
    if dt is None:
        dt = get_beijing_time()
    elif dt.tzinfo is None:
        # 如果是naive datetime，假设它是北京时间
        dt = BEIJING_TZ.localize(dt)
    
    return dt.strftime(format_str)


def convert_to_beijing_time(dt):
    """
    将其他时区的时间转换为北京时间
    
    Args:
        dt: datetime对象（可以是naive或aware）
    
    Returns:
        北京时间（naive datetime对象）
    """
    if dt is None:
        return None
    
    if dt.tzinfo is None:
        # 如果是naive datetime，假设它是UTC时间并转换为北京时间
        utc_dt = pytz.utc.localize(dt)
        beijing_dt = utc_dt.astimezone(BEIJING_TZ)
    else:
        # 如果有时区信息，直接转换
        beijing_dt = dt.astimezone(BEIJING_TZ)
    
    return beijing_dt.replace(tzinfo=None)


def get_beijing_timestamp():
    """
    获取北京时间的timestamp字符串，用于文件名等
    格式：YYYYMMDD_HHMMSS
    """
    return get_beijing_time().strftime('%Y%m%d_%H%M%S')


def get_beijing_date_str():
    """
    获取北京时间的日期字符串
    格式：YYYY-MM-DD
    """
    return get_beijing_time().strftime('%Y-%m-%d')


def get_beijing_datetime_str():
    """
    获取北京时间的完整日期时间字符串
    格式：YYYY-MM-DD HH:MM:SS
    """
    return get_beijing_time().strftime('%Y-%m-%d %H:%M:%S')


def get_beijing_time_display():
    """
    获取用于显示的中文时间格式
    格式：YYYY年MM月DD日 HH:MM
    """
    return get_beijing_time().strftime('%Y年%m月%d日 %H:%M')


def get_beijing_time_display_en():
    """
    获取用于显示的英文时间格式
    格式：Month DD, YYYY at HH:MM AM/PM
    """
    return get_beijing_time().strftime('%B %d, %Y at %I:%M %p')
