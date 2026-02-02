from flask import Flask, render_template, request
import os, pickle, base64, subprocess

app = Flask(__name__)
UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

# 反序列化端点
@app.route("/vuln.php")
def vuln_php():
    data = request.args.get("data", "")
    try:
        # 先 Base64 解码
        raw = base64.b64decode(data)
        # 再反序列化
        obj = pickle.loads(raw)
        return f"反序列化结果: {obj}"
    except Exception as e:
        return f"Error: {e}", 400

# 后门攻击端点
@app.route("/upload.php", methods=["POST"])
def upload_php():
    f = request.files["file"]
    save_path = os.path.join(UPLOAD_DIR, f.filename)
    f.save(save_path)                  # 漏洞：无类型/扩展名校验
    return f"saved to {save_path}"

# 主页路由
@app.route("/")
def home():
    return render_template("index.html")

# 显式定义 /index 路由
@app.route("/index")
def index():
    return render_template("index.html")

# 关于页面
@app.route("/about")
def about():
    return render_template("about.html")

# 管理后台页面
@app.route("/admin")
def admin():
    # 简单示例：直接渲染模板
    return render_template("admin.html")

# SQL注入攻击测试端点
@app.route("/sql_injection")
def sql_injection():
    # 模拟数据库查询，故意使用不安全的方式处理用户输入
    user_id = request.args.get("id", "1")
    # 不安全的查询构建方式，允许SQL注入
    query = f"SELECT * FROM users WHERE id = {user_id}"
    # 模拟执行查询
    # 实际应用中，这里应该使用参数化查询
    return f"执行的查询: {query}<br>模拟查询结果: 假设用户ID为 {user_id} 的用户信息"

# XSS注入攻击测试端点
@app.route("/xss")
def xss():
    # 故意不安全地处理用户输入，允许XSS攻击
    user_input = request.args.get("input", "Hello World")
    # 直接将用户输入插入到HTML中，不进行任何过滤或转义
    return f"你输入的内容: {user_input}"

# 命令注入攻击测试端点
@app.route("/command_injection")
def command_injection():
    # 故意不安全地处理用户输入，允许命令注入
    filename = request.args.get("file", "test.txt")
    # 不安全的命令执行方式，允许命令注入
    # 使用shell=True，并且直接拼接用户输入到命令中
    try:
        result = subprocess.check_output(f"dir {filename}", shell=True, text=True)
        return f"命令执行结果:<br><pre>{result}</pre>"
    except Exception as e:
        return f"Error: {e}"

# XML实体注入攻击测试端点
@app.route("/xml_injection", methods=["POST"])
def xml_injection():
    # 故意不安全地处理XML输入，允许XXE攻击
    import xml.etree.ElementTree as ET
    # 接收XML数据
    xml_data = request.data
    if not xml_data:
        return "请提交XML数据"
    # 不安全的XML解析，允许外部实体
    # 实际应用中，应该禁用外部实体
    try:
        tree = ET.fromstring(xml_data)
        return f"解析成功: {tree.tag}"
    except Exception as e:
        return f"Error: {e}"

# 拒绝服务攻击测试端点
@app.route("/dos")
def dos():
    # 故意设计成容易受到拒绝服务攻击的端点
    # 允许用户指定要分配的内存大小
    memory_size = request.args.get("size", "10")
    # 允许用户指定要执行的循环次数
    loop_count = request.args.get("loop", "1000")
    
    try:
        memory_size = int(memory_size)
        loop_count = int(loop_count)
        
        # 分配大量内存
        large_list = []
        for i in range(memory_size):
            large_list.append("x" * 1024 * 1024)  # 每次添加1MB数据
        
        # 执行大量循环，消耗CPU
        result = 0
        for i in range(loop_count):
            result += i
        
        return f"分配了大约 {memory_size} MB 内存<br>执行了 {loop_count} 次循环<br>结果: {result}"
    except Exception as e:
        return f"Error: {e}"

# CC恶意攻击和恶意扫描行为测试端点
# 用于记录和展示CC攻击和恶意扫描行为
attack_records = {}

@app.route("/cc_test")
def cc_test():
    # 获取客户端IP
    client_ip = request.remote_addr
    import time
    current_time = time.time()
    
    # 记录请求
    if client_ip not in attack_records:
        attack_records[client_ip] = []
    attack_records[client_ip].append(current_time)
    
    # 清理过期记录（1分钟内的记录）
    attack_records[client_ip] = [t for t in attack_records[client_ip] if current_time - t < 60]
    
    # 检查是否有恶意扫描行为
    path = request.path
    query_string = request.query_string.decode('utf-8')
    malicious_patterns = ["../../../", "../", "/etc/passwd", "/windows/win.ini", "union select", "or 1=1"]
    is_malicious = any(pattern in query_string.lower() for pattern in malicious_patterns)
    
    # 统计请求次数
    request_count = len(attack_records[client_ip])
    
    # 模拟处理延迟，增加CC攻击的效果
    time.sleep(0.1)  # 延迟100毫秒
    
    # 返回结果
    result = f"客户端IP: {client_ip}<br>"
    result += f"1分钟内的请求次数: {request_count}<br>"
    result += f"是否检测到恶意扫描: {'是' if is_malicious else '否'}<br>"
    result += f"当前时间: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())}"
    
    return result

# 测试指南页面
@app.route("/test_guide")
def test_guide():
    return render_template("test_guide.html")

# 新的测试页面路由
@app.route("/sql_injection_test")
def sql_injection_test():
    return render_template("sql_injection_test.html")

@app.route("/xss_test")
def xss_test():
    return render_template("xss_test.html")

@app.route("/command_injection_test")
def command_injection_test():
    return render_template("command_injection_test.html")

@app.route("/xml_injection_test")
def xml_injection_test():
    return render_template("xml_injection_test.html")

@app.route("/dos_test")
def dos_test():
    return render_template("dos_test.html")

@app.route("/cc_test_test")
def cc_test_test():
    return render_template("cc_test_test.html")

@app.route("/deserialization_test")
def deserialization_test():
    return render_template("deserialization_test.html")

@app.route("/webshell_test")
def webshell_test():
    return render_template("webshell_test.html")

# 404 错误处理
@app.errorhandler(404)
def page_not_found(e):
    # 返回自定义模板，或者简单的字符串
    return render_template("404.html"), 404

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=20031, debug=True)
