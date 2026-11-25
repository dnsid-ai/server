// Copyright 2026 Known Systems AI, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package store holds what the store's plugins share: an error a plugin
// wraps so a caller can match it whichever plugin returned it.
package store

import "errors"

// ErrMigrationFailed is the error a store returns when it cannot bring a
// database's schema to its own.
var ErrMigrationFailed = errors.New("the database's schema cannot be brought to this server's")
