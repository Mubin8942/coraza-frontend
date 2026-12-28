/**
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import { createFileRoute, Navigate } from '@tanstack/react-router';

import { AllAiEnginesPage } from '@/components/fleet/AiShield';
import { useAllClusters } from '@/hooks/useConsoleMode';

// Central's page of all engines. On an Edge it is in the Admin Area; old links still find it
const RouteComponent = () => (useAllClusters() ? <AllAiEnginesPage /> : <Navigate to="/admin/ai-shield-engine" replace />);

export const Route = createFileRoute('/ai-shield/engine/')({
  component: RouteComponent,
});
