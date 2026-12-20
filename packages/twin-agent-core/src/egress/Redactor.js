'use strict';
Object.defineProperty(exports, "__esModule", { value: true });
exports.maskValue = maskValue;
exports.redact = redact;
/** 计算 finding 的展示标签。 */
function findingLabel(f) {
    return f.label ?? f.type;
}
/**
 * 按类型计算遮蔽后的字符串。
 * @param finding 敏感命中
 * @returns 遮蔽文本
 */
function maskValue(finding) {
    const v = String(finding.match);
    switch (finding.type) {
        case 'pem_private_key':
            return '【已脱敏：PEM私钥】';
        case 'id_card':
            return v.slice(0, 6) + '*'.repeat(8) + v.slice(-4);
        case 'phone':
            return v.slice(0, 3) + '****' + v.slice(-4);
        case 'bank_card':
            return v.slice(0, 4) + '*'.repeat(Math.max(4, v.length - 8)) + v.slice(-4);
        case 'email': {
            const at = v.indexOf('@');
            const local = v.slice(0, at);
            const domain = v.slice(at + 1);
            return local.charAt(0) + '*'.repeat(Math.max(1, local.length - 1)) + '@' + domain;
        }
        default:
            // 各类密钥/令牌：短串全遮，长串保留前 4 位用于辨识
            if (v.length <= 8)
                return '*'.repeat(v.length);
            return v.slice(0, 4) + '*'.repeat(Math.min(v.length - 4, 24));
    }
}
/**
 * 对文本按命中列表脱敏。
 * @param text 原始文本
 * @param findings 带 start/end/type/match 的命中列表
 * @returns 脱敏文本与完整报告
 */
function redact(text, findings) {
    let out = String(text ?? '');
    const report = [];
    const ordered = Array.from(findings).sort((a, b) => b.start - a.start);
    for (const f of ordered) {
        const masked = maskValue(f);
        out = out.slice(0, f.start) + masked + out.slice(f.end);
        report.push({ type: f.type, label: findingLabel(f), before: f.match, after: masked });
    }
    return { redacted: out, report: report.reverse() };
}
