// Copyright Coraza Kubernetes Operator contributors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// This port is based on the original Coraza, created by Juan Pablo Tosso and
// the OWASP Coraza contributors.
//
// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//! Rule helpers used by the Coraza engine.

mod group;
mod key_regex;
mod multiphase;
mod operator;
mod plain_names;
mod rule;
mod transformation;
mod variable;

pub(crate) use group::{RuleGroup, RuleObserver};
pub(crate) use key_regex::{KeyRegex, KeyTexts};
pub(crate) use multiphase::loses_body_setvar;
pub(crate) use operator::RuleOperator;
pub(crate) use plain_names::{PlainNames, plain_names_missed};
pub(crate) use rule::Rule;
pub use transformation::TransformationChain;
pub(crate) use transformation::{Reading, TransformationFunction, TransformationValue};
pub(crate) use variable::{CollectionView, VariableException, VariableKey, VariableSpec};
