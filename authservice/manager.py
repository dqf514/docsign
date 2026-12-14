import json
import os
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# 与主应用统一使用北京时间（naive）；原 datetime.utcnow() 与全站时间口径差 8 小时
from timezone_utils import get_beijing_time_naive

from werkzeug.security import generate_password_hash, check_password_hash


class PasswordManager:
    """
    Manage password records and access logs using JSON files.
    """

    def __init__(self, data_dir: Optional[str] = None):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.data_dir = data_dir or os.path.join(base_dir, "data")
        os.makedirs(self.data_dir, exist_ok=True)

        self.password_file = os.path.join(self.data_dir, "passwords.json")
        self.log_file = os.path.join(self.data_dir, "access_logs.json")

        self._ensure_file(self.password_file, [])
        self._ensure_file(self.log_file, [])

    def _ensure_file(self, path: str, default):
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as f:
                json.dump(default, f, ensure_ascii=False, indent=2)

    def _load_passwords(self) -> List[Dict]:
        with open(self.password_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write_json(self, path: str, data) -> None:
        # 先写临时文件再原子替换：避免写入中途崩溃/断电留下截断的 JSON
        # （一旦损坏，所有密码服务接口都会持续 500）
        tmp_path = f"{path}.tmp.{os.getpid()}"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, path)

    def _save_passwords(self, data: List[Dict]):
        self._write_json(self.password_file, data)

    def _load_logs(self) -> List[Dict]:
        with open(self.log_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def _save_logs(self, data: List[Dict]):
        self._write_json(self.log_file, data)

    def list_passwords(self) -> List[Dict]:
        return self._load_passwords()

    def get_password(self, resource_id: str) -> Optional[Dict]:
        for record in self._load_passwords():
            if record["resource_id"] == resource_id:
                return record
        return None

    def create_password(self, resource_id: str, label: str, raw_password: str, notes: str = "") -> Dict:
        if self.get_password(resource_id):
            raise ValueError("Resource ID already exists")

        now = get_beijing_time_naive().isoformat()
        record = {
            "resource_id": resource_id,
            "label": label,
            "notes": notes,
            "password_hash": generate_password_hash(raw_password),
            "created_at": now,
            "updated_at": now,
        }

        data = self._load_passwords()
        data.append(record)
        self._save_passwords(data)
        return record

    def update_password(
        self,
        resource_id: str,
        label: Optional[str] = None,
        new_password: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Dict:
        data = self._load_passwords()
        updated = None
        for record in data:
            if record["resource_id"] == resource_id:
                if label is not None:
                    record["label"] = label
                if notes is not None:
                    record["notes"] = notes
                if new_password:
                    record["password_hash"] = generate_password_hash(new_password)
                record["updated_at"] = get_beijing_time_naive().isoformat()
                updated = record
                break

        if not updated:
            raise ValueError("Resource not found")

        self._save_passwords(data)
        return updated

    def delete_password(self, resource_id: str) -> bool:
        data = self._load_passwords()
        new_data = [record for record in data if record["resource_id"] != resource_id]

        if len(new_data) == len(data):
            raise ValueError("Resource not found")

        self._save_passwords(new_data)
        return True

    def verify_password(self, resource_id: Optional[str], raw_password: str) -> Tuple[bool, Optional[str]]:
        """
        Verify password. If resource_id is None, try to match any password record.
        Returns tuple (success, matched_resource_id)
        """
        if resource_id:
            record = self.get_password(resource_id)
            if record and check_password_hash(record["password_hash"], raw_password):
                return True, resource_id
            return False, resource_id

        # No resource specified: attempt to match any password
        for record in self._load_passwords():
            if check_password_hash(record["password_hash"], raw_password):
                return True, record["resource_id"]

        return False, None

    def record_log(self, resource_id: str, success: bool, client_ip: str, user_agent: str):
        logs = self._load_logs()
        logs.append(
            {
                "resource_id": resource_id,
                "success": success,
                "client_ip": client_ip,
                "user_agent": user_agent[:256],
                "timestamp": get_beijing_time_naive().isoformat(),
            }
        )
        # Limit log size to avoid unlimited growth
        if len(logs) > 5000:
            logs = logs[-5000:]
        self._save_logs(logs)

    def list_logs(self, limit: int = 200) -> List[Dict]:
        logs = self._load_logs()
        if limit:
            return list(reversed(logs))[:limit]
        return list(reversed(logs))

