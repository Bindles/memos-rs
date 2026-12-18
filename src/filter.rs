use crate::db::MemoRow;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Num(i64),
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Not,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Dot,
    Minus,
    Plus,
    Eof,
}

fn lex(input: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            '[' => {
                out.push(Tok::LBracket);
                i += 1;
            }
            ']' => {
                out.push(Tok::RBracket);
                i += 1;
            }
            ',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            '.' => {
                out.push(Tok::Dot);
                i += 1;
            }
            '-' => {
                out.push(Tok::Minus);
                i += 1;
            }
            '+' => {
                out.push(Tok::Plus);
                i += 1;
            }
            '=' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                out.push(Tok::Eq);
                i += 2;
            }
            '!' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                out.push(Tok::Ne);
                i += 2;
            }
            '!' => {
                out.push(Tok::Not);
                i += 1;
            }
            '<' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                out.push(Tok::Le);
                i += 2;
            }
            '>' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                out.push(Tok::Ge);
                i += 2;
            }
            '<' => {
                out.push(Tok::Lt);
                i += 1;
            }
            '>' => {
                out.push(Tok::Gt);
                i += 1;
            }
            '&' if i + 1 < chars.len() && chars[i + 1] == '&' => {
                out.push(Tok::And);
                i += 2;
            }
            '|' if i + 1 < chars.len() && chars[i + 1] == '|' => {
                out.push(Tok::Or);
                i += 2;
            }
            '"' | '\'' => {
                let quote = c;
                i += 1;
                let mut s = String::new();
                while i < chars.len() && chars[i] != quote {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                        s.push(chars[i]);
                    } else {
                        s.push(chars[i]);
                    }
                    i += 1;
                }
                if i >= chars.len() {
                    return Err("unterminated string".to_string());
                }
                i += 1;
                out.push(Tok::Str(s));
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                let num = text
                    .parse::<i64>()
                    .map_err(|_| "invalid number".to_string())?;
                out.push(Tok::Num(num));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                out.push(Tok::Ident(text));
            }
            _ => return Err(format!("unexpected character {c:?}")),
        }
    }
    out.push(Tok::Eof);
    Ok(out)
}

#[derive(Clone, Debug)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug)]
enum ValExpr {
    Field(String),
    Lit(Value),
    Now,
    Duration(i64),
    Method(Box<ValExpr>, String, Vec<ValExpr>),
    Arith(Box<ValExpr>, char, Box<ValExpr>),
    List(Vec<ValExpr>),
}

#[derive(Clone, Debug)]
enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Cmp(ValExpr, Op, ValExpr),
    In(ValExpr, ValExpr),
    Truthy(ValExpr),
    Exists(String, Box<Expr>),
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    vars: Vec<String>,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos]
    }
    fn next(&mut self) -> Tok {
        let t = self.toks[self.pos].clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }
    fn ident(&mut self) -> Result<String, String> {
        match self.next() {
            Tok::Ident(s) => Ok(s),
            other => Err(format!("expected identifier, got {other:?}")),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_or()
    }
    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while *self.peek() == Tok::Or {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_not()?;
        while *self.peek() == Tok::And {
            self.next();
            let right = self.parse_not()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_not(&mut self) -> Result<Expr, String> {
        if *self.peek() == Tok::Not {
            self.next();
            let inner = self.parse_not()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_atom()
    }
    fn parse_atom(&mut self) -> Result<Expr, String> {
        if *self.peek() == Tok::LParen {
            self.next();
            let inner = self.parse_expr()?;
            if self.next() != Tok::RParen {
                return Err("expected ')'".to_string());
            }
            return Ok(inner);
        }
        // tags.exists(t, <expr>)
        if let Tok::Ident(name) = self.peek().clone() {
            if name == "tags"
                && self.toks.get(self.pos + 1) == Some(&Tok::Dot)
                && self.toks.get(self.pos + 2) == Some(&Tok::Ident("exists".to_string()))
            {
                self.next();
                self.next();
                self.next();
                if self.next() != Tok::LParen {
                    return Err("expected '('".to_string());
                }
                let var = self.ident()?;
                if self.next() != Tok::Comma {
                    return Err("expected ','".to_string());
                }
                self.vars.push(var.clone());
                let body = self.parse_expr()?;
                self.vars.pop();
                if self.next() != Tok::RParen {
                    return Err("expected ')'".to_string());
                }
                return Ok(Expr::Exists(var, Box::new(body)));
            }
        }
        let left = self.parse_value()?;
        match self.peek().clone() {
            Tok::Eq => {
                self.next();
                Ok(Expr::Cmp(left, Op::Eq, self.parse_value()?))
            }
            Tok::Ne => {
                self.next();
                Ok(Expr::Cmp(left, Op::Ne, self.parse_value()?))
            }
            Tok::Lt => {
                self.next();
                Ok(Expr::Cmp(left, Op::Lt, self.parse_value()?))
            }
            Tok::Le => {
                self.next();
                Ok(Expr::Cmp(left, Op::Le, self.parse_value()?))
            }
            Tok::Gt => {
                self.next();
                Ok(Expr::Cmp(left, Op::Gt, self.parse_value()?))
            }
            Tok::Ge => {
                self.next();
                Ok(Expr::Cmp(left, Op::Ge, self.parse_value()?))
            }
            Tok::Ident(s) if s == "in" => {
                self.next();
                Ok(Expr::In(left, self.parse_value()?))
            }
            _ => Ok(Expr::Truthy(left)),
        }
    }
    fn parse_value(&mut self) -> Result<ValExpr, String> {
        let mut left = self.parse_add()?;
        loop {
            if *self.peek() != Tok::Dot {
                break;
            }
            self.next();
            let method = self.ident()?;
            if self.next() != Tok::LParen {
                return Err("expected '(' after method name".to_string());
            }
            let mut args = Vec::new();
            if *self.peek() != Tok::RParen {
                loop {
                    args.push(self.parse_value()?);
                    if *self.peek() == Tok::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
            }
            if self.next() != Tok::RParen {
                return Err("expected ')'".to_string());
            }
            left = ValExpr::Method(Box::new(left), method, args);
        }
        Ok(left)
    }
    fn parse_add(&mut self) -> Result<ValExpr, String> {
        let mut left = self.parse_primary()?;
        loop {
            match self.peek() {
                Tok::Minus => {
                    self.next();
                    let right = self.parse_primary()?;
                    left = ValExpr::Arith(Box::new(left), '-', Box::new(right));
                }
                Tok::Plus => {
                    self.next();
                    let right = self.parse_primary()?;
                    left = ValExpr::Arith(Box::new(left), '+', Box::new(right));
                }
                _ => break,
            }
        }
        Ok(left)
    }
    fn parse_primary(&mut self) -> Result<ValExpr, String> {
        match self.next() {
            Tok::Str(s) => Ok(ValExpr::Lit(Value::String(s))),
            Tok::Num(n) => Ok(ValExpr::Lit(Value::from(n))),
            Tok::Minus => {
                if let Tok::Num(n) = self.next() {
                    Ok(ValExpr::Lit(Value::from(-n)))
                } else {
                    Err("expected number after '-'".to_string())
                }
            }
            Tok::Ident(s) => match s.as_str() {
                "true" => Ok(ValExpr::Lit(Value::Bool(true))),
                "false" => Ok(ValExpr::Lit(Value::Bool(false))),
                "null" | "NULL" => Ok(ValExpr::Lit(Value::Null)),
                "now" => Ok(ValExpr::Now),
                "duration" => {
                    if self.next() != Tok::LParen {
                        return Err("expected '(' after duration".to_string());
                    }
                    let arg = match self.next() {
                        Tok::Str(v) => v,
                        _ => return Err("duration expects a string".to_string()),
                    };
                    if self.next() != Tok::RParen {
                        return Err("expected ')'".to_string());
                    }
                    Ok(ValExpr::Duration(parse_duration(&arg)?))
                }
                _ => {
                    if self.vars.iter().any(|v| v == &s) {
                        Ok(ValExpr::Field(format!("$var:{s}")))
                    } else {
                        Ok(ValExpr::Field(s))
                    }
                }
            },
            Tok::LParen => {
                let inner = self.parse_value()?;
                if self.next() != Tok::RParen {
                    return Err("expected ')'".to_string());
                }
                Ok(inner)
            }
            Tok::LBracket => {
                let mut items = Vec::new();
                if *self.peek() != Tok::RBracket {
                    loop {
                        items.push(self.parse_value()?);
                        if *self.peek() == Tok::Comma {
                            self.next();
                        } else {
                            break;
                        }
                    }
                }
                if self.next() != Tok::RBracket {
                    return Err("expected ']'".to_string());
                }
                Ok(ValExpr::List(items))
            }
            other => Err(format!("unexpected token {other:?}")),
        }
    }
}

fn parse_duration(text: &str) -> Result<i64, String> {
    let text = text.trim();
    let (num, unit) = text.split_at(text.find(|c: char| c.is_alphabetic()).unwrap_or(text.len()));
    let n: i64 = num.parse().map_err(|_| "invalid duration".to_string())?;
    let secs = match unit {
        "s" | "" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86400,
        "w" => n * 7 * 86400,
        _ => return Err("invalid duration unit".to_string()),
    };
    Ok(secs)
}

pub struct FilterContext<'a> {
    pub memo: &'a MemoRow,
    pub tags: Vec<String>,
    pub has_attachments: bool,
    pub has_location: bool,
    pub has_image_attachment: bool,
    pub space_name: Option<String>,
    pub now: i64,
    pub vars: Vec<(String, Value)>,
}

fn field_value(ctx: &FilterContext<'_>, name: &str) -> Result<Value, String> {
    if let Some(var) = name.strip_prefix("$var:") {
        return ctx
            .vars
            .iter()
            .rev()
            .find(|(k, _)| k == var)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("unknown variable {var}"));
    }
    let prop = ctx.memo.payload.get("property");
    let prop_bool = |key: &str| {
        prop.and_then(|p| p.get(key))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    let val = match name {
        "name" => Value::String(format!("memos/{}", ctx.memo.uid)),
        "content" => Value::String(ctx.memo.content.clone()),
        "creator" => Value::String(format!("users/{}", ctx.memo.creator_username)),
        "created_ts" => Value::from(ctx.memo.created_ts),
        "updated_ts" => Value::from(ctx.memo.updated_ts),
        "pinned" => Value::Bool(ctx.memo.pinned),
        "visibility" => Value::String(ctx.memo.visibility.clone()),
        "state" => Value::String(ctx.memo.row_status.clone()),
        "space" => match &ctx.space_name {
            Some(s) => Value::String(s.clone()),
            None => Value::Null,
        },
        "parent" => match &ctx.memo.parent_uid {
            Some(p) => Value::String(format!("memos/{p}")),
            None => Value::Null,
        },
        "tags" => Value::Array(ctx.tags.iter().cloned().map(Value::String).collect()),
        "has_task_list" => Value::Bool(prop_bool("hasTaskList")),
        "has_link" => Value::Bool(prop_bool("hasLink")),
        "has_code" => Value::Bool(prop_bool("hasCode")),
        "has_incomplete_tasks" => Value::Bool(prop_bool("hasIncompleteTasks")),
        "has_location" => Value::Bool(ctx.has_location),
        "has_attachments" => Value::Bool(ctx.has_attachments),
        "has_image" => Value::Bool(prop_bool("hasInlineImage") || ctx.has_image_attachment),
        _ => return Err(format!("undeclared reference to '{name}'")),
    };
    Ok(val)
}

fn eval_value(ctx: &FilterContext<'_>, expr: &ValExpr) -> Result<Value, String> {
    match expr {
        ValExpr::Field(name) => field_value(ctx, name),
        ValExpr::Lit(v) => Ok(v.clone()),
        ValExpr::Now => Ok(Value::from(ctx.now)),
        ValExpr::Duration(secs) => Ok(Value::from(*secs)),
        ValExpr::List(items) => {
            let mut out = Vec::new();
            for item in items {
                out.push(eval_value(ctx, item)?);
            }
            Ok(Value::Array(out))
        }
        ValExpr::Method(target, method, args) => {
            let base = eval_value(ctx, target)?;
            let arg = args.first().map(|a| eval_value(ctx, a)).transpose()?;
            let text = base.as_str().unwrap_or_default();
            let needle = arg.as_ref().and_then(Value::as_str).unwrap_or_default();
            match method.as_str() {
                "contains" => Ok(Value::Bool(text.contains(needle))),
                "startsWith" => Ok(Value::Bool(text.starts_with(needle))),
                "endsWith" => Ok(Value::Bool(text.ends_with(needle))),
                "size" => Ok(Value::from(match &base {
                    Value::Array(a) => a.len() as i64,
                    Value::String(s) => s.chars().count() as i64,
                    _ => 0,
                })),
                "matches" => Ok(Value::Bool(text.contains(needle))),
                other => Err(format!("unsupported method {other}")),
            }
        }
        ValExpr::Arith(left, op, right) => {
            let l = eval_value(ctx, left)?;
            let r = eval_value(ctx, right)?;
            let ln = value_as_i64(&l).ok_or_else(|| "left side is not a number".to_string())?;
            let rn = value_as_i64(&r).ok_or_else(|| "right side is not a number".to_string())?;
            Ok(Value::from(if *op == '-' { ln - rn } else { ln + rn }))
        }
    }
}

fn value_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn compare_values(left: &Value, op: &Op, right: &Value) -> Result<bool, String> {
    let result = match op {
        Op::Eq => values_equal(left, right),
        Op::Ne => !values_equal(left, right),
        Op::Lt | Op::Le | Op::Gt | Op::Ge => {
            if let (Some(l), Some(r)) = (value_as_i64(left), value_as_i64(right)) {
                match op {
                    Op::Lt => l < r,
                    Op::Le => l <= r,
                    Op::Gt => l > r,
                    Op::Ge => l >= r,
                    _ => unreachable!(),
                }
            } else if let (Some(l), Some(r)) = (left.as_str(), right.as_str()) {
                match op {
                    Op::Lt => l < r,
                    Op::Le => l <= r,
                    Op::Gt => l > r,
                    Op::Ge => l >= r,
                    _ => unreachable!(),
                }
            } else {
                return Err("cannot compare values".to_string());
            }
        }
    };
    Ok(result)
}

fn values_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(a), Value::Number(b)) => {
            a.as_i64() == b.as_i64() || a.as_f64() == b.as_f64()
        }
        _ => left == right,
    }
}

fn eval_expr(ctx: &mut FilterContext<'_>, expr: &Expr) -> Result<bool, String> {
    match expr {
        Expr::Or(a, b) => Ok(eval_expr(ctx, a)? || eval_expr(ctx, b)?),
        Expr::And(a, b) => Ok(eval_expr(ctx, a)? && eval_expr(ctx, b)?),
        Expr::Not(a) => Ok(!eval_expr(ctx, a)?),
        Expr::Cmp(left, op, right) => {
            let l = eval_value(ctx, left)?;
            let r = eval_value(ctx, right)?;
            compare_values(&l, op, &r)
        }
        Expr::In(left, right) => {
            let l = eval_value(ctx, left)?;
            let r = eval_value(ctx, right)?;
            match r {
                Value::Array(items) => Ok(items.iter().any(|item| values_equal(&l, item))),
                Value::String(text) => Ok(l.as_str().map(|s| text.contains(s)).unwrap_or(false)),
                _ => Err("'in' expects a list".to_string()),
            }
        }
        Expr::Truthy(value) => match eval_value(ctx, value)? {
            Value::Bool(b) => Ok(b),
            _ => Err("filter term is not a boolean".to_string()),
        },
        Expr::Exists(var, body) => {
            let tags = field_value(ctx, "tags")?;
            let items = tags.as_array().cloned().unwrap_or_default();
            for item in items {
                ctx.vars.push((var.clone(), item));
                let res = eval_expr(ctx, body);
                ctx.vars.pop();
                if res? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

fn cel_compile_error(input: &str, message: &str) -> String {
    let lines: Vec<&str> = input.split('\n').collect();
    let line_no = lines.len().max(1);
    let last_line = lines.last().copied().unwrap_or("");
    let col = last_line.chars().count() + 1;
    let line = last_line.trim_end_matches('\r');
    let detail = if message.contains("Eof") || message.contains("EOF") {
        "mismatched input '<EOF>' expecting {'[', '{', '(', '.', '-', '!', 'true', 'false', 'null', NUM_FLOAT, NUM_INT, NUM_UINT, STRING, BYTES, IDENTIFIER}".to_string()
    } else {
        message.to_string()
    };
    let marker = format!("{}^", ".".repeat(col.saturating_sub(1)));
    format!(
        "invalid filter: failed to compile filter: ERROR: <input>:{line_no}:{col}: Syntax error: {detail}\n | {line}\n | {marker}"
    )
}

pub struct CompiledFilter {
    expr: Expr,
}

impl CompiledFilter {
    pub fn compile(input: &str) -> Result<Self, String> {
        let toks = lex(input).map_err(|e| format!("invalid filter: {e}"))?;
        let mut parser = Parser {
            toks,
            pos: 0,
            vars: Vec::new(),
        };
        let expr = parser
            .parse_expr()
            .map_err(|e| cel_compile_error(input, &e))?;
        if *parser.peek() != Tok::Eof {
            return Err(cel_compile_error(input, "unexpected trailing tokens"));
        }
        Ok(Self { expr })
    }

    pub fn matches(&self, ctx: &mut FilterContext<'_>) -> Result<bool, String> {
        eval_expr(ctx, &self.expr).map_err(|e| format!("invalid filter: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> MemoRow {
        MemoRow {
            id: 1,
            uid: "abc".into(),
            creator_id: 1,
            created_ts: 1000,
            updated_ts: 1000,
            row_status: "NORMAL".into(),
            content: "Hello world #new".into(),
            visibility: "PUBLIC".into(),
            pinned: true,
            payload: json!({"tags":["new"],"property":{"hasLink":true}}),
            space_id: None,
            parent_uid: None,
            creator_username: "admin".into(),
        }
    }

    fn check(expr: &str, expect: bool) {
        let memo = sample();
        let filter = CompiledFilter::compile(expr).unwrap();
        let mut ctx = FilterContext {
            memo: &memo,
            tags: vec!["new".into()],
            has_attachments: false,
            has_location: false,
            has_image_attachment: false,
            space_name: None,
            now: 1000,
            vars: Vec::new(),
        };
        assert_eq!(filter.matches(&mut ctx).unwrap(), expect, "{expr}");
    }

    #[test]
    fn core_expressions() {
        check("pinned == true", true);
        check("visibility == \"PUBLIC\" && name == \"memos/abc\"", true);
        check("content.contains(\"Hello\")", true);
        check("content.contains(\"missing\")", false);
        check("tags.exists(t, t == \"new\")", true);
        check("tags.exists(t, t == \"old\")", false);
        check("\"new\" in tags", true);
        check("parent == null", true);
        check("created_ts > now - duration(\"1h\")", true);
        check("has_link && !has_task_list", true);
        check("name in [\"memos/abc\", \"memos/def\"]", true);
        check("visibility == \"PRIVATE\" || pinned", true);
    }

    #[test]
    fn rejects_bad_syntax() {
        assert!(CompiledFilter::compile("pinned ==").is_err());
        let memo = sample();
        let filter = CompiledFilter::compile("unknown_field == 1")
            .expect("unknown fields fail at evaluation");
        let mut ctx = FilterContext {
            memo: &memo,
            tags: vec!["new".into()],
            has_attachments: false,
            has_location: false,
            has_image_attachment: false,
            space_name: None,
            now: 1000,
            vars: Vec::new(),
        };
        assert!(filter.matches(&mut ctx).is_err());
    }
}
