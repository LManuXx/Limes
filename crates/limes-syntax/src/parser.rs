//! Unambiguous LL(1) recursive-descent parser for `.limes` v1.0 with bounded
//! expression nesting depth.

use limes_types::{
    BudgetScope, CapabilityKind, ConfidentialityLevel, DefaultPosture, FieldPath, IntegrityLevel,
    QualifiedIdent, TargetName, WindowSpec,
};

use crate::ast::{
    CapabilityClause, CapabilityDecl, CompOp, DeclStmt, EffectStmt, Expr, HeaderStmt, LatticeSpec,
    LimitDecl, LimitMetric, Literal, LogicalOp, MaskSelector, PolicyFile, RuleDecl, RuleVerdict,
    Span,
};
use crate::lexer::{SyntaxError, Token, TokenKind, tokenize};

/// Maximum parenthesized / logical expression nesting depth (`Fail-Closed` stack guard).
pub const MAX_EXPR_DEPTH: usize = 64;

/// Parses a complete `.limes` source string into a [`PolicyFile`] AST.
///
/// # Errors
/// Returns [`SyntaxError`] on any lexical or grammatical error.
pub fn parse_policy(source: &str) -> Result<PolicyFile, SyntaxError> {
    let tokens = tokenize(source)?;
    let mut parser = Parser {
        source,
        tokens: &tokens,
        cursor: 0,
    };
    let policy = parser.parse_policy_file()?;
    parser.expect_kind(&TokenKind::Eof, "end of policy file")?;
    Ok(policy)
}

struct Parser<'a> {
    source: &'a str,
    tokens: &'a [Token],
    cursor: usize,
}

impl Parser<'_> {
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.cursor)
            .or_else(|| self.tokens.last())
            .unwrap_or(&EOF_FALLBACK)
    }

    fn advance(&mut self) -> &Token {
        let tok = self
            .tokens
            .get(self.cursor)
            .or_else(|| self.tokens.last())
            .unwrap_or(&EOF_FALLBACK);
        if self.cursor + 1 < self.tokens.len() {
            self.cursor += 1;
        }
        tok
    }

    fn eat_optional_semi(&mut self) {
        while matches!(self.peek().kind, TokenKind::Semi) {
            let _ = self.advance();
        }
    }

    fn err_at(&self, span: Span, msg: impl Into<String>) -> SyntaxError {
        SyntaxError::from_source(self.source, span, msg)
    }

    fn expect_kind(&mut self, expected: &TokenKind, label: &str) -> Result<Span, SyntaxError> {
        let tok = self.peek().clone();
        if &tok.kind == expected {
            let _ = self.advance();
            Ok(tok.span)
        } else {
            Err(self.err_at(tok.span, format!("expected {label}, found {:?}", tok.kind)))
        }
    }

    fn expect_ident(&mut self, label: &str) -> Result<(String, Span), SyntaxError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(name) => {
                let _ = self.advance();
                Ok((name, tok.span))
            }
            _ => Err(self.err_at(tok.span, format!("expected {label}, found {:?}", tok.kind))),
        }
    }

    fn expect_string(&mut self, label: &str) -> Result<(String, Span), SyntaxError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Str(val) => {
                let _ = self.advance();
                Ok((val, tok.span))
            }
            _ => Err(self.err_at(tok.span, format!("expected {label}, found {:?}", tok.kind))),
        }
    }

    fn parse_policy_file(&mut self) -> Result<PolicyFile, SyntaxError> {
        let start_span = self.expect_kind(&TokenKind::KwPolicy, "'policy' keyword")?;
        let (name, _) = self.expect_ident("policy name")?;

        let version = if matches!(self.peek().kind, TokenKind::KwVersion) {
            let _ = self.advance();
            let (ver, _) = self.expect_string("policy version string")?;
            Some(ver)
        } else {
            None
        };

        self.expect_kind(&TokenKind::LBrace, "'{' opening policy body")?;

        let mut headers = Vec::new();
        let mut declarations = Vec::new();

        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            match &self.peek().kind {
                TokenKind::KwDefault | TokenKind::KwPinSchemas | TokenKind::KwImport => {
                    headers.push(self.parse_header_stmt()?);
                }
                TokenKind::KwTool
                | TokenKind::KwResource
                | TokenKind::KwPrompt
                | TokenKind::KwSampling => {
                    declarations.push(DeclStmt::Capability(self.parse_capability_decl()?));
                }
                TokenKind::KwRule => {
                    declarations.push(DeclStmt::Rule(self.parse_rule_decl()?));
                }
                TokenKind::KwLimit => {
                    declarations.push(DeclStmt::Limit(self.parse_limit_decl()?));
                }
                _ => {
                    let bad = self.peek();
                    return Err(self.err_at(
                        bad.span,
                        "expected header ('default', 'pin_schemas', 'import') or declaration ('tool', 'resource', 'prompt', 'sampling', 'rule', 'limit')",
                    ));
                }
            }
            self.eat_optional_semi();
        }

        let end_span = self.expect_kind(&TokenKind::RBrace, "'}' closing policy body")?;
        Ok(PolicyFile {
            name,
            version,
            headers,
            declarations,
            span: start_span.merge(end_span),
        })
    }

    fn parse_header_stmt(&mut self) -> Result<HeaderStmt, SyntaxError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::KwDefault => {
                let _ = self.advance();
                let next = self.peek().clone();
                let posture = match next.kind {
                    TokenKind::KwDeny => {
                        let _ = self.advance();
                        DefaultPosture::Deny
                    }
                    TokenKind::KwAllow => {
                        let _ = self.advance();
                        DefaultPosture::Allow
                    }
                    _ => {
                        return Err(
                            self.err_at(next.span, "expected 'deny' or 'allow' after 'default'")
                        );
                    }
                };
                Ok(HeaderStmt::DefaultPosture {
                    posture,
                    span: tok.span.merge(next.span),
                })
            }
            TokenKind::KwPinSchemas => {
                let _ = self.advance();
                let next = self.peek().clone();
                let TokenKind::Bool(enabled) = next.kind else {
                    return Err(self.err_at(
                        next.span,
                        "expected boolean ('true' or 'false') after 'pin_schemas'",
                    ));
                };
                let _ = self.advance();
                Ok(HeaderStmt::PinSchemas {
                    enabled,
                    span: tok.span.merge(next.span),
                })
            }
            TokenKind::KwImport => {
                let _ = self.advance();
                let (path, end_span) = self.expect_string("import module path string")?;
                Ok(HeaderStmt::Import {
                    path,
                    span: tok.span.merge(end_span),
                })
            }
            _ => Err(self.err_at(tok.span, "expected header directive")),
        }
    }

    fn parse_cap_kind(&mut self) -> Result<(CapabilityKind, Span), SyntaxError> {
        let tok = self.peek().clone();
        let kind = match tok.kind {
            TokenKind::KwTool => CapabilityKind::Tool,
            TokenKind::KwResource => CapabilityKind::Resource,
            TokenKind::KwPrompt => CapabilityKind::Prompt,
            TokenKind::KwSampling => CapabilityKind::Sampling,
            _ => {
                return Err(self.err_at(
                    tok.span,
                    "expected capability kind ('tool', 'resource', 'prompt', 'sampling')",
                ));
            }
        };
        let _ = self.advance();
        Ok((kind, tok.span))
    }

    fn parse_qual_ident(
        &mut self,
        allow_wildcard: bool,
    ) -> Result<(QualifiedIdent, Span), SyntaxError> {
        let (first, start_span) = self.expect_ident("capability or namespace identifier")?;
        if matches!(self.peek().kind, TokenKind::ColonColon) {
            let _ = self.advance();
            let next = self.peek().clone();
            match next.kind {
                TokenKind::Star if allow_wildcard => {
                    let _ = self.advance();
                    Ok((
                        QualifiedIdent {
                            namespace: Some(first),
                            name: TargetName::Wildcard,
                        },
                        start_span.merge(next.span),
                    ))
                }
                TokenKind::Ident(local) => {
                    let _ = self.advance();
                    Ok((
                        QualifiedIdent {
                            namespace: Some(first),
                            name: TargetName::Exact(local),
                        },
                        start_span.merge(next.span),
                    ))
                }
                _ => Err(self.err_at(next.span, "expected capability name or '*' after '::'")),
            }
        } else {
            Ok((
                QualifiedIdent {
                    namespace: None,
                    name: TargetName::Exact(first),
                },
                start_span,
            ))
        }
    }

    fn parse_capability_decl(&mut self) -> Result<CapabilityDecl, SyntaxError> {
        let (kind, start_span) = self.parse_cap_kind()?;
        let (target, _) = self.parse_qual_ident(true)?;
        self.expect_kind(&TokenKind::LBrace, "'{' opening capability block")?;

        let mut clauses = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            clauses.push(self.parse_capability_clause()?);
            self.eat_optional_semi();
        }

        let end_span = self.expect_kind(&TokenKind::RBrace, "'}' closing capability block")?;
        Ok(CapabilityDecl {
            kind,
            target,
            clauses,
            span: start_span.merge(end_span),
        })
    }

    fn parse_capability_clause(&mut self) -> Result<CapabilityClause, SyntaxError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::KwAllowCall => {
                let _ = self.advance();
                let (condition, end_span) = if matches!(self.peek().kind, TokenKind::KwWhen) {
                    let _ = self.advance();
                    let expr = self.parse_expr(0)?;
                    let sp = expr.span();
                    (Some(expr), sp)
                } else {
                    (None, tok.span)
                };
                Ok(CapabilityClause::AllowCall {
                    condition,
                    span: tok.span.merge(end_span),
                })
            }
            TokenKind::KwClearance => {
                let _ = self.advance();
                let spec = self.parse_lattice_spec()?;
                Ok(CapabilityClause::Clearance {
                    span: tok.span.merge(spec.span),
                    spec,
                })
            }
            TokenKind::KwHydrate => {
                let _ = self.advance();
                self.expect_kind(&TokenKind::KwFields, "'fields' after 'hydrate'")?;
                self.expect_kind(&TokenKind::LBracket, "'[' opening field list")?;
                let mut fields = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                    let (field_str, _) = self.expect_string("hydrated field name string")?;
                    fields.push(field_str);
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        let _ = self.advance();
                    } else {
                        break;
                    }
                }
                let end_span = self.expect_kind(&TokenKind::RBracket, "']' closing field list")?;
                Ok(CapabilityClause::HydrateFields {
                    fields,
                    span: tok.span.merge(end_span),
                })
            }
            TokenKind::KwOnResult => {
                let _ = self.advance();
                let (effects, end_span) = self.parse_effect_block()?;
                Ok(CapabilityClause::OnResult {
                    effects,
                    span: tok.span.merge(end_span),
                })
            }
            TokenKind::KwOnError => {
                let _ = self.advance();
                let (effects, end_span) = self.parse_effect_block()?;
                Ok(CapabilityClause::OnError {
                    effects,
                    span: tok.span.merge(end_span),
                })
            }
            _ => Err(self.err_at(
                tok.span,
                "expected capability clause ('allow_call', 'clearance', 'hydrate', 'on_result', 'on_error')",
            )),
        }
    }

    fn parse_effect_block(&mut self) -> Result<(Vec<EffectStmt>, Span), SyntaxError> {
        let _ = self.expect_kind(&TokenKind::LBrace, "'{' opening effect block")?;
        let mut effects = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            effects.push(self.parse_effect_stmt()?);
            self.eat_optional_semi();
        }
        let end_span = self.expect_kind(&TokenKind::RBrace, "'}' closing effect block")?;
        Ok((effects, end_span))
    }

    fn parse_effect_stmt(&mut self) -> Result<EffectStmt, SyntaxError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::KwTaint => {
                let _ = self.advance();
                let spec = self.parse_lattice_spec()?;
                Ok(EffectStmt::Taint {
                    span: tok.span.merge(spec.span),
                    spec,
                })
            }
            TokenKind::KwCommitHistory => {
                let _ = self.advance();
                let (condition, end_span) = if matches!(self.peek().kind, TokenKind::KwWhen) {
                    let _ = self.advance();
                    let expr = self.parse_expr(0)?;
                    let sp = expr.span();
                    (Some(expr), sp)
                } else {
                    (None, tok.span)
                };
                Ok(EffectStmt::CommitHistory {
                    condition,
                    span: tok.span.merge(end_span),
                })
            }
            TokenKind::KwMask => {
                let _ = self.advance();
                let selector_tok = self.peek().clone();
                let selector = match selector_tok.kind {
                    TokenKind::KwFields => {
                        let _ = self.advance();
                        self.expect_kind(&TokenKind::LBracket, "'[' opening mask path list")?;
                        let mut paths = Vec::new();
                        while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                            let (raw_path, path_span) = match &self.peek().kind {
                                TokenKind::Str(_) => self.expect_string("field path")?,
                                _ => self.parse_field_path_string()?,
                            };
                            let parsed = FieldPath::parse(&raw_path)
                                .map_err(|e| self.err_at(path_span, e.to_string()))?;
                            paths.push(parsed);
                            if matches!(self.peek().kind, TokenKind::Comma) {
                                let _ = self.advance();
                            } else {
                                break;
                            }
                        }
                        self.expect_kind(&TokenKind::RBracket, "']' closing mask path list")?;
                        MaskSelector::Fields(paths)
                    }
                    TokenKind::KwPattern => {
                        let _ = self.advance();
                        let (pat, _) = self.expect_string("regex pattern string")?;
                        MaskSelector::Pattern(pat)
                    }
                    TokenKind::KwSecretsAuto => {
                        let _ = self.advance();
                        MaskSelector::SecretsAuto
                    }
                    _ => {
                        return Err(self.err_at(
                            selector_tok.span,
                            "expected 'fields', 'pattern', or 'secrets_auto' after 'mask'",
                        ));
                    }
                };
                self.expect_kind(&TokenKind::KwAs, "'as' in mask clause")?;
                self.expect_kind(&TokenKind::KwVaultToken, "'vault_token' in mask clause")?;
                self.expect_kind(&TokenKind::LParen, "'(' before vault confidentiality level")?;
                let (vault_level, _) = self.parse_conf_level()?;
                let end_span =
                    self.expect_kind(&TokenKind::RParen, "')' after vault confidentiality level")?;
                Ok(EffectStmt::Mask {
                    selector,
                    vault_level,
                    span: tok.span.merge(end_span),
                })
            }
            _ => Err(self.err_at(
                tok.span,
                "expected effect statement ('taint', 'commit_history', 'mask')",
            )),
        }
    }

    fn parse_lattice_spec(&mut self) -> Result<LatticeSpec, SyntaxError> {
        let first = self.peek().clone();
        let mut confidentiality = None;
        let mut integrity = None;
        let mut compartments = Vec::new();
        let mut end_span = first.span;
        let mut parsed_any = false;

        loop {
            let tok = self.peek().clone();
            match tok.kind {
                TokenKind::KwConfidentiality => {
                    if confidentiality.is_some() {
                        return Err(
                            self.err_at(tok.span, "duplicate 'confidentiality' in lattice spec")
                        );
                    }
                    let _ = self.advance();
                    self.expect_kind(&TokenKind::Assign, "'=' after 'confidentiality'")?;
                    let (conf, sp) = self.parse_conf_level()?;
                    confidentiality = Some(conf);
                    end_span = sp;
                    parsed_any = true;
                }
                TokenKind::KwIntegrity => {
                    if integrity.is_some() {
                        return Err(self.err_at(tok.span, "duplicate 'integrity' in lattice spec"));
                    }
                    let _ = self.advance();
                    self.expect_kind(&TokenKind::Assign, "'=' after 'integrity'")?;
                    let (integ, sp) = self.parse_integ_level()?;
                    integrity = Some(integ);
                    end_span = sp;
                    parsed_any = true;
                }
                TokenKind::KwCompartment => {
                    let _ = self.advance();
                    self.expect_kind(&TokenKind::Assign, "'=' after 'compartment'")?;
                    let (name, sp) = self.expect_string("compartment name")?;
                    if !compartments.contains(&name) {
                        compartments.push(name);
                    }
                    end_span = sp;
                    parsed_any = true;
                }
                TokenKind::KwCompartments => {
                    let _ = self.advance();
                    self.expect_kind(&TokenKind::Assign, "'=' after 'compartments'")?;
                    self.expect_kind(&TokenKind::LBracket, "'[' opening compartment list")?;
                    while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                        let (name, _) = self.expect_string("compartment name")?;
                        if !compartments.contains(&name) {
                            compartments.push(name);
                        }
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            let _ = self.advance();
                        } else {
                            break;
                        }
                    }
                    end_span =
                        self.expect_kind(&TokenKind::RBracket, "']' closing compartment list")?;
                    parsed_any = true;
                }
                _ if !parsed_any => {
                    return Err(self.err_at(
                        tok.span,
                        "expected 'confidentiality = ...', 'integrity = ...', or 'compartment = ...'",
                    ));
                }
                _ => break,
            }

            if matches!(self.peek().kind, TokenKind::Comma) {
                let _ = self.advance();
            } else {
                break;
            }
        }

        Ok(LatticeSpec {
            confidentiality,
            integrity,
            compartments,
            span: first.span.merge(end_span),
        })
    }

    fn parse_conf_level(&mut self) -> Result<(ConfidentialityLevel, Span), SyntaxError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::ConfConst(c) => {
                let _ = self.advance();
                Ok((c, tok.span))
            }
            TokenKind::Ident(ref s) if s == "INTERNAL" => {
                let _ = self.advance();
                Ok((ConfidentialityLevel::Internal, tok.span))
            }
            _ => Err(self.err_at(
                tok.span,
                "expected confidentiality level ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'PII', 'SECRET')",
            )),
        }
    }

    fn parse_integ_level(&mut self) -> Result<(IntegrityLevel, Span), SyntaxError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::IntegConst(i) => {
                let _ = self.advance();
                Ok((i, tok.span))
            }
            TokenKind::Ident(ref s) if s == "INTERNAL" => {
                let _ = self.advance();
                Ok((IntegrityLevel::Internal, tok.span))
            }
            _ => Err(self.err_at(
                tok.span,
                "expected integrity level ('UNTRUSTED', 'EXTERNAL_VERIFIED', 'INTERNAL', 'TRUSTED_USER', 'SYSTEM')",
            )),
        }
    }

    fn parse_rule_decl(&mut self) -> Result<RuleDecl, SyntaxError> {
        let start_span = self.expect_kind(&TokenKind::KwRule, "'rule' keyword")?;
        let (name, _) = self.expect_ident("rule name")?;
        self.expect_kind(&TokenKind::LBrace, "'{' opening rule block")?;

        let v_tok = self.peek().clone();
        let verdict = match v_tok.kind {
            TokenKind::KwAllow => RuleVerdict::Allow,
            TokenKind::KwRequireApproval => RuleVerdict::RequireApproval,
            TokenKind::KwDeny => RuleVerdict::Deny,
            _ => {
                return Err(self.err_at(
                    v_tok.span,
                    "expected rule verdict ('allow', 'require_approval', 'deny')",
                ));
            }
        };
        let _ = self.advance();

        let kind = if matches!(
            self.peek().kind,
            TokenKind::KwTool | TokenKind::KwResource | TokenKind::KwPrompt | TokenKind::KwSampling
        ) {
            let (k, _) = self.parse_cap_kind()?;
            Some(k)
        } else {
            None
        };

        let (target, _) = self.parse_qual_ident(true)?;

        let mut params = Vec::new();
        if matches!(self.peek().kind, TokenKind::LParen) {
            let _ = self.advance();
            while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                let (param, _) = self.expect_ident("parameter name")?;
                params.push(param);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
            self.expect_kind(&TokenKind::RParen, "')' closing parameter list")?;
        }

        let condition = if matches!(self.peek().kind, TokenKind::KwWhen) {
            let _ = self.advance();
            Some(self.parse_expr(0)?)
        } else {
            None
        };

        let message = if matches!(self.peek().kind, TokenKind::KwMessage) {
            let _ = self.advance();
            let (msg, _) = self.expect_string("rule message string")?;
            Some(msg)
        } else {
            None
        };

        self.eat_optional_semi();
        let end_span = self.expect_kind(&TokenKind::RBrace, "'}' closing rule block")?;

        Ok(RuleDecl {
            name,
            verdict,
            kind,
            target,
            params,
            condition,
            message,
            span: start_span.merge(end_span),
        })
    }

    fn parse_limit_decl(&mut self) -> Result<LimitDecl, SyntaxError> {
        let start_span = self.expect_kind(&TokenKind::KwLimit, "'limit' keyword")?;
        let metric_tok = self.peek().clone();
        let metric = match metric_tok.kind {
            TokenKind::KwCount => {
                let _ = self.advance();
                self.expect_kind(&TokenKind::LParen, "'(' after 'count'")?;
                let (target, _) = self.parse_qual_ident(true)?;
                self.expect_kind(&TokenKind::RParen, "')' after capability name")?;
                LimitMetric::Count(target)
            }
            TokenKind::KwSum => {
                let _ = self.advance();
                self.expect_kind(&TokenKind::LParen, "'(' after 'sum'")?;
                let (target, _) = self.parse_qual_ident(false)?;
                self.expect_kind(&TokenKind::Dot, "'.' before summed field path")?;
                let (raw_field, field_span) = self.parse_field_path_string()?;
                let field = FieldPath::parse(&raw_field)
                    .map_err(|e| self.err_at(field_span, e.to_string()))?;
                self.expect_kind(&TokenKind::RParen, "')' closing 'sum(...)'")?;
                LimitMetric::Sum { target, field }
            }
            _ => {
                return Err(self.err_at(
                    metric_tok.span,
                    "expected 'count(...)' or 'sum(...)' after 'limit'",
                ));
            }
        };

        self.expect_kind(&TokenKind::Le, "'<=' in limit declaration")?;
        let num_tok = self.peek().clone();
        let TokenKind::Number(ceiling) = num_tok.kind else {
            return Err(self.err_at(num_tok.span, "expected numeric limit ceiling"));
        };
        let _ = self.advance();

        self.expect_kind(&TokenKind::KwPer, "'per' before window specification")?;
        let win_tok = self.peek().clone();
        let mut end_span = win_tok.span;
        let window = match win_tok.kind {
            TokenKind::KwSession => {
                let _ = self.advance();
                WindowSpec::Session
            }
            TokenKind::Duration { count, unit } => {
                let _ = self.advance();
                let ms = unit.to_millis(count).ok_or_else(|| {
                    self.err_at(win_tok.span, "window duration overflows milliseconds")
                })?;
                WindowSpec::SlidingMs(ms)
            }
            _ => {
                return Err(self.err_at(
                    win_tok.span,
                    "expected 'session' or duration literal (e.g., '30s', '15m', '1h', '7d')",
                ));
            }
        };

        let scope = if matches!(self.peek().kind, TokenKind::KwScope) {
            let _ = self.advance();
            let sc_tok = self.peek().clone();
            end_span = sc_tok.span;
            match sc_tok.kind {
                TokenKind::KwSession => {
                    let _ = self.advance();
                    BudgetScope::Session
                }
                TokenKind::KwPrincipal => {
                    let _ = self.advance();
                    BudgetScope::Principal
                }
                TokenKind::KwGlobal => {
                    let _ = self.advance();
                    BudgetScope::Global
                }
                _ => {
                    return Err(self.err_at(
                        sc_tok.span,
                        "expected 'session', 'principal', or 'global' after 'scope'",
                    ));
                }
            }
        } else {
            match window {
                WindowSpec::Session => BudgetScope::Session,
                WindowSpec::SlidingMs(_) => BudgetScope::Principal,
            }
        };

        let condition = if matches!(self.peek().kind, TokenKind::KwWhen) {
            let _ = self.advance();
            let expr = self.parse_expr(0)?;
            end_span = expr.span();
            Some(expr)
        } else {
            None
        };

        let message = if matches!(self.peek().kind, TokenKind::KwMessage) {
            let _ = self.advance();
            let (msg, sp) = self.expect_string("limit violation message string")?;
            end_span = sp;
            Some(msg)
        } else {
            None
        };

        Ok(LimitDecl {
            metric,
            ceiling,
            window,
            scope,
            condition,
            message,
            span: start_span.merge(end_span),
        })
    }

    // --- Expression Hierarchy (OR -> AND -> NOT -> Comparison -> Primary) ---

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, SyntaxError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(self.err_at(
                self.peek().span,
                "expression exceeds maximum nesting depth (64)",
            ));
        }
        self.parse_or_expr(depth)
    }

    fn parse_or_expr(&mut self, depth: usize) -> Result<Expr, SyntaxError> {
        let mut left = self.parse_and_expr(depth)?;
        while matches!(self.peek().kind, TokenKind::KwOr) {
            let _ = self.advance();
            let right = self.parse_and_expr(depth + 1)?;
            let span = left.span().merge(right.span());
            left = Expr::Logical {
                left: Box::new(left),
                op: LogicalOp::Or,
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_and_expr(&mut self, depth: usize) -> Result<Expr, SyntaxError> {
        let mut left = self.parse_unary_expr(depth)?;
        while matches!(self.peek().kind, TokenKind::KwAnd) {
            let _ = self.advance();
            let right = self.parse_unary_expr(depth + 1)?;
            let span = left.span().merge(right.span());
            left = Expr::Logical {
                left: Box::new(left),
                op: LogicalOp::And,
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_unary_expr(&mut self, depth: usize) -> Result<Expr, SyntaxError> {
        if matches!(self.peek().kind, TokenKind::KwNot) {
            let start = self.advance().span;
            let inner = self.parse_unary_expr(depth + 1)?;
            let span = start.merge(inner.span());
            Ok(Expr::Not {
                inner: Box::new(inner),
                span,
            })
        } else {
            self.parse_primary_or_comparison(depth)
        }
    }

    fn parse_primary_or_comparison(&mut self, depth: usize) -> Result<Expr, SyntaxError> {
        if matches!(self.peek().kind, TokenKind::LParen) {
            let start = self.advance().span;
            let inner = self.parse_expr(depth + 1)?;
            let end =
                self.expect_kind(&TokenKind::RParen, "')' closing parenthesized expression")?;
            let wrapped = with_updated_span(inner, start.merge(end));
            return self.parse_comparison_tail(wrapped, depth);
        }

        let operand = self.parse_operand(depth)?;
        self.parse_comparison_tail(operand, depth)
    }

    fn parse_comparison_tail(&mut self, left: Expr, depth: usize) -> Result<Expr, SyntaxError> {
        let next = self.peek().clone();
        let comp_op = match next.kind {
            TokenKind::EqEq => Some(CompOp::Eq),
            TokenKind::NotEq => Some(CompOp::Ne),
            TokenKind::Lt => Some(CompOp::Lt),
            TokenKind::Le => Some(CompOp::Le),
            TokenKind::Gt => Some(CompOp::Gt),
            TokenKind::Ge => Some(CompOp::Ge),
            _ => None,
        };

        if let Some(op) = comp_op {
            let _ = self.advance();
            let right = self.parse_operand_with_context(depth, Some(&left))?;
            let span = left.span().merge(right.span());
            return Ok(Expr::Compare {
                left: Box::new(left),
                op,
                right: Box::new(right),
                span,
            });
        }

        if matches!(next.kind, TokenKind::KwIn) {
            let _ = self.advance();
            self.expect_kind(&TokenKind::LBracket, "'[' after 'in'")?;
            let mut list = Vec::new();
            while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                let (lit, _) = self.parse_literal(Some(&left))?;
                list.push(lit);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    let _ = self.advance();
                } else {
                    break;
                }
            }
            let end = self.expect_kind(&TokenKind::RBracket, "']' closing 'in [...]' list")?;
            let span = left.span().merge(end);
            return Ok(Expr::InList {
                operand: Box::new(left),
                list,
                span,
            });
        }

        Ok(left)
    }

    fn parse_operand(&mut self, depth: usize) -> Result<Expr, SyntaxError> {
        self.parse_operand_with_context(depth, None)
    }

    fn parse_operand_with_context(
        &mut self,
        depth: usize,
        lhs_context: Option<&Expr>,
    ) -> Result<Expr, SyntaxError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::KwSession => {
                let _ = self.advance();
                self.expect_kind(&TokenKind::Dot, "'.' after 'session'")?;
                let attr = self.peek().clone();
                match attr.kind {
                    TokenKind::KwConfidentiality => {
                        let _ = self.advance();
                        Ok(Expr::SessionConfidentiality(tok.span.merge(attr.span)))
                    }
                    TokenKind::KwIntegrity => {
                        let _ = self.advance();
                        Ok(Expr::SessionIntegrity(tok.span.merge(attr.span)))
                    }
                    TokenKind::KwHasCompartment => {
                        let _ = self.advance();
                        self.expect_kind(&TokenKind::LParen, "'(' after 'session.has_compartment'")?;
                        let (name, _) = self.expect_string("compartment name")?;
                        let end = self.expect_kind(
                            &TokenKind::RParen,
                            "')' closing 'session.has_compartment'",
                        )?;
                        Ok(Expr::SessionHasCompartment {
                            name,
                            span: tok.span.merge(end),
                        })
                    }
                    _ => Err(self.err_at(
                        attr.span,
                        "expected 'confidentiality', 'integrity', or 'has_compartment' after 'session.'",
                    )),
                }
            }
            TokenKind::KwCalledBefore => {
                let _ = self.advance();
                self.expect_kind(&TokenKind::LParen, "'(' after 'called_before'")?;
                let (target, _) = self.parse_qual_ident(false)?;
                let end = self.expect_kind(&TokenKind::RParen, "')' after 'called_before(...)'")?;
                Ok(Expr::CalledBefore {
                    target,
                    span: tok.span.merge(end),
                })
            }
            TokenKind::KwHasVaultLabel => {
                let _ = self.advance();
                self.expect_kind(&TokenKind::LParen, "'(' after 'has_vault_label'")?;
                let (raw_path, path_span) = self.parse_field_path_string()?;
                let field = FieldPath::parse(&raw_path)
                    .map_err(|e| self.err_at(path_span, e.to_string()))?;
                self.expect_kind(&TokenKind::Comma, "',' in 'has_vault_label'")?;
                let (level, _) = self.parse_conf_level()?;
                let end = self.expect_kind(&TokenKind::RParen, "')' closing 'has_vault_label'")?;
                Ok(Expr::HasVaultLabel {
                    field,
                    level,
                    span: tok.span.merge(end),
                })
            }
            TokenKind::Builtin(func) => {
                let _ = self.advance();
                self.expect_kind(&TokenKind::LParen, "'(' after builtin function")?;
                let mut args = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                    args.push(self.parse_expr(depth + 1)?);
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        let _ = self.advance();
                    } else {
                        break;
                    }
                }
                let end = self.expect_kind(&TokenKind::RParen, "')' closing builtin call")?;
                Ok(Expr::BuiltinCall {
                    func,
                    args,
                    span: tok.span.merge(end),
                })
            }
            TokenKind::Str(_)
            | TokenKind::Number(_)
            | TokenKind::Bool(_)
            | TokenKind::ConfConst(_)
            | TokenKind::IntegConst(_) => {
                let (lit, sp) = self.parse_literal(lhs_context)?;
                Ok(Expr::Lit(lit, sp))
            }
            TokenKind::Ident(ref s) if s == "INTERNAL" => {
                let _ = self.advance();
                let lit = match lhs_context {
                    Some(Expr::SessionIntegrity(_)) => Literal::Integ(IntegrityLevel::Internal),
                    _ => Literal::Conf(ConfidentialityLevel::Internal),
                };
                Ok(Expr::Lit(lit, tok.span))
            }
            TokenKind::Ident(_) => {
                let (raw_path, span) = self.parse_field_path_string()?;
                let path =
                    FieldPath::parse(&raw_path).map_err(|e| self.err_at(span, e.to_string()))?;
                Ok(Expr::Field(path, span))
            }
            _ => Err(self.err_at(
                tok.span,
                format!("unexpected token in expression: {:?}", tok.kind),
            )),
        }
    }

    fn parse_literal(
        &mut self,
        lhs_context: Option<&Expr>,
    ) -> Result<(Literal, Span), SyntaxError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Str(s) => {
                let _ = self.advance();
                Ok((Literal::Str(s), tok.span))
            }
            TokenKind::Number(n) => {
                let _ = self.advance();
                Ok((Literal::Number(n), tok.span))
            }
            TokenKind::Bool(b) => {
                let _ = self.advance();
                Ok((Literal::Bool(b), tok.span))
            }
            TokenKind::ConfConst(c) => {
                let _ = self.advance();
                Ok((Literal::Conf(c), tok.span))
            }
            TokenKind::IntegConst(i) => {
                let _ = self.advance();
                Ok((Literal::Integ(i), tok.span))
            }
            TokenKind::Ident(ref s) if s == "INTERNAL" => {
                let _ = self.advance();
                let lit = match lhs_context {
                    Some(Expr::SessionIntegrity(_)) => Literal::Integ(IntegrityLevel::Internal),
                    _ => Literal::Conf(ConfidentialityLevel::Internal),
                };
                Ok((lit, tok.span))
            }
            _ => Err(self.err_at(tok.span, "expected literal value")),
        }
    }

    fn parse_field_path_string(&mut self) -> Result<(String, Span), SyntaxError> {
        let (first, mut span) = self.expect_ident("field name")?;
        let mut buf = first;
        if matches!(self.peek().kind, TokenKind::BracketStar) {
            let ws = self.advance().span;
            span = span.merge(ws);
            buf.push_str("[*]");
        }
        while matches!(self.peek().kind, TokenKind::Dot) {
            let _ = self.advance();
            let (seg, seg_span) = self.expect_ident("nested field name")?;
            span = span.merge(seg_span);
            buf.push('.');
            buf.push_str(&seg);
            if matches!(self.peek().kind, TokenKind::BracketStar) {
                let ws = self.advance().span;
                span = span.merge(ws);
                buf.push_str("[*]");
            }
        }
        Ok((buf, span))
    }
}

fn with_updated_span(expr: Expr, span: Span) -> Expr {
    match expr {
        Expr::Logical {
            left, op, right, ..
        } => Expr::Logical {
            left,
            op,
            right,
            span,
        },
        Expr::Not { inner, .. } => Expr::Not { inner, span },
        Expr::Compare {
            left, op, right, ..
        } => Expr::Compare {
            left,
            op,
            right,
            span,
        },
        Expr::InList { operand, list, .. } => Expr::InList {
            operand,
            list,
            span,
        },
        Expr::SessionConfidentiality(_) => Expr::SessionConfidentiality(span),
        Expr::SessionIntegrity(_) => Expr::SessionIntegrity(span),
        Expr::SessionHasCompartment { name, .. } => Expr::SessionHasCompartment { name, span },
        Expr::CalledBefore { target, .. } => Expr::CalledBefore { target, span },
        Expr::HasVaultLabel { field, level, .. } => Expr::HasVaultLabel { field, level, span },
        Expr::BuiltinCall { func, args, .. } => Expr::BuiltinCall { func, args, span },
        Expr::Field(p, _) => Expr::Field(p, span),
        Expr::Lit(l, _) => Expr::Lit(l, span),
    }
}

static EOF_FALLBACK: Token = Token {
    kind: TokenKind::Eof,
    span: Span { start: 0, end: 0 },
};
