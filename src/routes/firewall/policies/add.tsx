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
import { createFileRoute } from '@tanstack/react-router';
import { useAtomValue } from 'jotai';

import { PolicyForm } from '@/components/firewall/PolicyForm';
import { useProjects } from '@/components/firewall/useFirewall';
import { newPolicy } from '@/config/firewall';
import { NO_PROJECT, projectAtom } from '@/stores/project';

const RouteComponent = () => {
  const project = useAtomValue(projectAtom);
  const projects = useProjects();
  // a new policy belongs to the project being looked at
  return <PolicyForm initial={newPolicy()} rev={null} project={project && project !== NO_PROJECT ? project : null} projects={projects} />;
};

export const Route = createFileRoute('/firewall/policies/add')({
  component: RouteComponent,
});
