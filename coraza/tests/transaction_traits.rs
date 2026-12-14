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

//! Preserve the cross-thread sharing contract of the public transaction and of the traits a host implements.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use coraza::{
        BodyProcessor,
        actions::{CustomAction, CustomActionFactory},
        transaction::Transaction,
        transformations::CustomTransformation,
    };

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn transaction_remains_send_and_sync() {
        assert_send_sync::<Transaction>();
    }

    #[test]
    fn custom_extension_trait_objects_remain_send_and_sync() {
        assert_send_sync::<Arc<dyn CustomAction>>();
        assert_send_sync::<CustomActionFactory>();
        assert_send_sync::<Arc<dyn BodyProcessor>>();
        assert_send_sync::<Arc<dyn CustomTransformation>>();
    }
}
