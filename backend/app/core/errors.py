"""错误码与异常。

错误码分段（docs/07 有对照表，前端按 code 决定交互，不靠字符串匹配）：
  0      成功
  1xxx   认证 / 权限 / 会话
  2xxx   资源与状态冲突
  3xxx   执行与校验
  5xxx   平台内部
"""

from __future__ import annotations

# 成功
OK = 0
# 1xxx
E_PARAM = 1001
E_AUTH = 1002
E_FORBIDDEN = 1003
E_LOGIN = 1004
# 2xxx
E_NOT_FOUND = 2001
E_CONFLICT = 2002
E_NEED_APPROVAL = 2003
E_PRECHECK = 2004
E_BUSY = 2005
E_WINDOW = 2006
E_QUOTA = 2007
# 3xxx
E_EXEC = 3001
E_VERIFY = 3002
E_ROLLBACK = 3003
# 5xxx
E_INTERNAL = 5000

MESSAGES = {
    E_PARAM: "请求参数不合法",
    E_AUTH: "未登录或登录已过期",
    E_FORBIDDEN: "没有权限执行该操作",
    E_LOGIN: "账号或口令不正确",
    E_NOT_FOUND: "资源不存在",
    E_CONFLICT: "当前状态不允许该操作",
    E_NEED_APPROVAL: "该操作需要审批放行",
    E_PRECHECK: "预检查未通过",
    E_BUSY: "任务繁忙，请稍后重试",
    E_WINDOW: "不在约定的维护窗口内",
    E_QUOTA: "已超出授权配额",
    E_EXEC: "执行失败",
    E_VERIFY: "验证未通过",
    E_ROLLBACK: "回滚失败",
    E_INTERNAL: "平台内部错误，请稍后重试",
}


class ApiError(Exception):
    """带错误码与建议动作的业务异常。

    hint 是给一线人员看的"下一步该点哪里"，前端会直接展示，
    因此不允许在这里塞堆栈、SQL 或原始命令。
    """

    def __init__(self, code: int, message: str | None = None, status: int = 400, hint: str | None = None):
        self.code = code
        self.message = message or MESSAGES.get(code, "操作失败")
        self.status = status
        self.hint = hint
        super().__init__(self.message)

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "hint": self.hint}


def ok(data=None, request_id: str | None = None) -> dict:
    return {"code": OK, "message": "success", "data": data, "request_id": request_id}


def fail(err: ApiError, request_id: str | None = None) -> dict:
    body = {"code": err.code, "message": err.message, "data": None, "hint": err.hint, "request_id": request_id}
    return body
